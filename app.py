import csv
import io
import os
import re
import smtplib
import sqlite3
import threading
from datetime import datetime
from email.message import EmailMessage

from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "dev-soc-secret-key")

DB_PATH = os.path.join(BASE_DIR, "soc.db")
ADMIN_USER = os.getenv("ADMIN_USER", "admin")
ADMIN_PASS_HASH = generate_password_hash(os.getenv("ADMIN_PASS", "admin123"))

# Tracks failed login attempts per IP in memory
failed_attempts = {}

# Common SQL Injection and XSS detection patterns
SQLI_PATTERN = re.compile(
    r"('|--|;|\bunion\b|\bselect\b|\bdrop\b|\binsert\b|\bor\s+1=1\b)",
    re.IGNORECASE,
)
XSS_PATTERN = re.compile(
    r"(<\s*script|javascript:|onerror\s*=|onload\s*=|<\s*img)",
    re.IGNORECASE,
)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                ip TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                details TEXT NOT NULL,
                user_agent TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                blocked_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        defaults = {
            "email_alerts_enabled": "true",
            "alert_receiver": os.getenv("ALERT_RECEIVER", os.getenv("GMAIL_USER", "")),
            "max_failed_attempts": "3",
        }
        for key, value in defaults.items():
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                (key, value),
            )
        conn.commit()


def get_settings():
    with get_db() as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    return {row["key"]: row["value"] for row in rows}


def get_client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "127.0.0.1"


def send_gmail_now(subject, body, receiver_override=None):
    gmail_user = os.getenv("GMAIL_USER", "").strip()
    gmail_pass = os.getenv("GMAIL_APP_PASSWORD", "").replace(" ", "").strip()
    settings = get_settings()
    receiver = (receiver_override or settings.get("alert_receiver") or gmail_user).strip()

    if not gmail_user or not gmail_pass or not receiver:
        return False, "Missing GMAIL_USER, GMAIL_APP_PASSWORD, or ALERT_RECEIVER in .env"

    msg = EmailMessage()
    msg["Subject"] = f"[Mini SOC Lab] {subject}"
    msg["From"] = gmail_user
    msg["To"] = receiver
    msg.set_content(body)

    try:
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=15) as server:
            server.starttls()
            server.login(gmail_user, gmail_pass)
            server.send_message(msg)
        return True, f"Email sent to {receiver}"
    except Exception as exc:
        print(f"[EMAIL ERROR] {exc}")
        return False, str(exc)


def send_gmail_async(subject, body):
    settings = get_settings()
    if settings.get("email_alerts_enabled", "true").lower() != "true":
        return
    send_gmail_now(subject, body)


def log_alert(ip, event_type, severity, details, send_mail=False, user_agent=None):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ua = user_agent or request.headers.get("User-Agent", "Unknown")[:120]

    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO alerts (timestamp, ip, event_type, severity, details, user_agent)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (now, ip, event_type, severity, details, ua),
        )
        conn.commit()

    if send_mail:
        email_body = (
            f"Mini SOC Lab Security Alert\n"
            f"---------------------------\n"
            f"Time:       {now}\n"
            f"Severity:   {severity}\n"
            f"Event Type: {event_type}\n"
            f"Source IP:  {ip}\n"
            f"Details:    {details}\n"
            f"User-Agent: {ua}\n"
        )
        send_gmail_async(f"{severity}: {event_type} from {ip}", email_body)


def is_ip_blocked(ip):
    with get_db() as conn:
        row = conn.execute(
            "SELECT ip FROM blocked_ips WHERE ip = ?", (ip,)
        ).fetchone()
    return row is not None


def block_ip(ip, reason):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with get_db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO blocked_ips (ip, reason, blocked_at) VALUES (?, ?, ?)",
            (ip, reason, now),
        )
        conn.commit()


def detect_payload(text):
    if not text:
        return None
    if SQLI_PATTERN.search(text):
        return "SQL_INJECTION_ATTEMPT"
    if XSS_PATTERN.search(text):
        return "XSS_ATTACK_ATTEMPT"
    return None


@app.before_request
def inspect_url_query():
    """Inspect URL query strings across all pages for SQLi or XSS attempts."""
    query = request.query_string.decode("utf-8", errors="ignore")
    attack = detect_payload(query)
    if attack:
        ip = get_client_ip()
        log_alert(
            ip,
            attack,
            "CRITICAL",
            f"Malicious query string detected on {request.path}: {query[:120]}",
            send_mail=True,
        )


# ---------------- PAGE ROUTES ----------------

@app.route("/")
def login_page():
    if session.get("logged_in"):
        return redirect(url_for("dashboard_page"))
    return render_template("login.html")


@app.route("/dashboard")
def dashboard_page():
    if not session.get("logged_in"):
        return redirect(url_for("login_page"))
    return render_template("dashboard.html", username=session.get("username", ADMIN_USER))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login_page"))


# ---------------- HONEYPOT TRAP ROUTES ----------------

@app.route("/admin-secret")
@app.route("/wp-login.php")
@app.route("/phpmyadmin")
@app.route("/.env-backup")
def honeypot_trap():
    ip = get_client_ip()
    log_alert(
        ip,
        "HONEYPOT_TRIGGERED",
        "CRITICAL",
        f"Unauthorized scanner/attacker accessed trap URL: {request.path}",
        send_mail=True,
    )
    return (
        "<h1>403 Forbidden</h1><p>Suspicious activity detected and logged by SOC.</p>",
        403,
    )


# ---------------- AUTH & API ROUTES ----------------

@app.route("/api/login", methods=["POST"])
def api_login():
    ip = get_client_ip()

    if is_ip_blocked(ip):
        log_alert(
            ip,
            "BLOCKED_IP_ACCESS",
            "HIGH",
            "Blocked IP attempted to access the login page.",
            send_mail=True,
        )
        return jsonify({"ok": False, "message": "Your IP is blocked by SOC firewall."}), 403

    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))

    # 1. Check for SQL Injection or XSS payloads
    attack = detect_payload(username) or detect_payload(password)
    if attack:
        log_alert(
            ip,
            attack,
            "CRITICAL",
            f"Suspicious login input detected for username='{username[:60]}'",
            send_mail=True,
        )
        return jsonify({"ok": False, "message": "Malicious input blocked and reported!"}), 400

    # 2. Validate credentials
    if username == ADMIN_USER and check_password_hash(ADMIN_PASS_HASH, password):
        failed_attempts.pop(ip, None)
        session["logged_in"] = True
        session["username"] = username
        log_alert(ip, "SUCCESSFUL_LOGIN", "LOW", f"Analyst '{username}' logged in.")
        return jsonify({"ok": True, "message": "Login successful."})

    # 3. Handle unknown user or wrong password + brute-force check
    settings = get_settings()
    threshold = max(1, int(settings.get("max_failed_attempts", "3")))
    failed_attempts[ip] = failed_attempts.get(ip, 0) + 1
    count = failed_attempts[ip]

    if count >= threshold:
        block_ip(ip, f"Brute-force threshold reached ({count} failed logins)")
        log_alert(
            ip,
            "BRUTE_FORCE_BLOCKED",
            "CRITICAL",
            f"IP auto-blocked after {count} failed logins. Last username tried: '{username}'",
            send_mail=True,
        )
        return jsonify({"ok": False, "message": "Too many failed attempts. IP blocked!"}), 403

    event_label = "UNKNOWN_SOURCE_LOGIN" if username != ADMIN_USER else "FAILED_LOGIN"
    log_alert(
        ip,
        event_label,
        "HIGH",
        f"Failed login attempt {count}/{threshold} using username='{username}'",
        send_mail=True,
    )
    return jsonify(
        {
            "ok": False,
            "message": f"Invalid credentials ({count}/{threshold} attempts). Alert sent to SOC.",
        }
    ), 401


def require_auth():
    if not session.get("logged_in"):
        return jsonify({"ok": False, "message": "Unauthorized"}), 401
    return None


@app.route("/api/stats")
def api_stats():
    auth_error = require_auth()
    if auth_error:
        return auth_error

    with get_db() as conn:
        alerts = [
            dict(row)
            for row in conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT 50"
            ).fetchall()
        ]
        blocked = [
            dict(row)
            for row in conn.execute(
                "SELECT * FROM blocked_ips ORDER BY blocked_at DESC"
            ).fetchall()
        ]
        total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        high_crit = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE severity IN ('HIGH', 'CRITICAL')"
        ).fetchone()[0]

    settings = get_settings()
    return jsonify(
        {
            "stats": {
                "total": total,
                "high_critical": high_crit,
                "blocked_count": len(blocked),
                "email_enabled": settings.get("email_alerts_enabled") == "true",
            },
            "alerts": alerts,
            "blocked_ips": blocked,
            "settings": settings,
        }
    )


@app.route("/api/settings", methods=["POST"])
def api_save_settings():
    auth_error = require_auth()
    if auth_error:
        return auth_error

    data = request.get_json(silent=True) or {}
    email_enabled = "true" if data.get("email_alerts_enabled") else "false"
    receiver = str(data.get("alert_receiver", "")).strip()
    threshold = str(max(1, min(20, int(data.get("max_failed_attempts", 3)))))

    with get_db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('email_alerts_enabled', ?)",
            (email_enabled,),
        )
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('alert_receiver', ?)",
            (receiver,),
        )
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('max_failed_attempts', ?)",
            (threshold,),
        )
        conn.commit()

    return jsonify({"ok": True, "message": "Settings saved successfully."})


@app.route("/api/test-email", methods=["POST"])
def api_test_email():
    auth_error = require_auth()
    if auth_error:
        return auth_error

    ok, msg = send_gmail_now(
        "Test Alert",
        "Your Mini SOC Lab Gmail alert connection is working properly!",
    )
    return jsonify({"ok": ok, "message": msg}), (200 if ok else 500)


@app.route("/api/unblock", methods=["POST"])
def api_unblock():
    auth_error = require_auth()
    if auth_error:
        return auth_error

    data = request.get_json(silent=True) or {}
    ip = str(data.get("ip", "")).strip()
    with get_db() as conn:
        conn.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))
        conn.commit()
    failed_attempts.pop(ip, None)
    log_alert(get_client_ip(), "IP_UNBLOCKED", "LOW", f"Analyst unblocked IP {ip}")
    return jsonify({"ok": True})


@app.route("/api/clear-alerts", methods=["POST"])
def api_clear_alerts():
    auth_error = require_auth()
    if auth_error:
        return auth_error

    with get_db() as conn:
        conn.execute("DELETE FROM alerts")
        conn.commit()
    return jsonify({"ok": True})


@app.route("/api/simulate", methods=["POST"])
def api_simulate():
    auth_error = require_auth()
    if auth_error:
        return auth_error

    data = request.get_json(silent=True) or {}
    attack_type = data.get("attack_type", "unknown_login")
    fake_ip = "203.0.113.45"

    if attack_type == "sqli":
        log_alert(
            fake_ip,
            "SQL_INJECTION_ATTEMPT",
            "CRITICAL",
            "Simulated payload: admin' OR 1=1 --",
            send_mail=True,
            user_agent="AttackSimulator/1.0",
        )
    elif attack_type == "bruteforce":
        block_ip(fake_ip, "Simulated brute-force attack")
        log_alert(
            fake_ip,
            "BRUTE_FORCE_BLOCKED",
            "CRITICAL",
            "Simulated 5 rapid failed logins from unknown source; IP blocked.",
            send_mail=True,
            user_agent="Hydra-Sim/1.0",
        )
    elif attack_type == "honeypot":
        log_alert(
            fake_ip,
            "HONEYPOT_TRIGGERED",
            "CRITICAL",
            "Simulated bot probed hidden trap route /wp-login.php",
            send_mail=True,
            user_agent="ScannerBot/2.1",
        )
    else:
        log_alert(
            fake_ip,
            "UNKNOWN_SOURCE_LOGIN",
            "HIGH",
            "Simulated login attempt from unrecognized user 'root_hacker'",
            send_mail=True,
            user_agent="UnknownClient/1.0",
        )

    return jsonify({"ok": True, "message": f"Simulated {attack_type} alert logged!"})


@app.route("/api/export-csv")
def api_export_csv():
    auth_error = require_auth()
    if auth_error:
        return auth_error

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Timestamp", "IP", "Event Type", "Severity", "Details", "User-Agent"])

    with get_db() as conn:
        for row in conn.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall():
            writer.writerow(
                [
                    row["id"],
                    row["timestamp"],
                    row["ip"],
                    row["event_type"],
                    row["severity"],
                    row["details"],
                    row["user_agent"],
                ]
            )

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=soc_alerts.csv"},
    )


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)