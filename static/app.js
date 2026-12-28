let settingsLoaded = false;

function escapeHtml(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function loadDashboard() {
  try {
    const res = await fetch("/api/stats");
    if (res.status === 401) {
      window.location.href = "/";
      return;
    }
    const data = await res.json();

    // Update top stats
    document.getElementById("stat-total").textContent = data.stats.total;
    document.getElementById("stat-high").textContent = data.stats.high_critical;
    document.getElementById("stat-blocked").textContent = data.stats.blocked_count;

    const emailEl = document.getElementById("stat-email");
    emailEl.textContent = data.stats.email_enabled ? "ON" : "OFF";
    emailEl.className = data.stats.email_enabled ? "text-success" : "text-danger";

    // Populate Alerts Table
    const tbody = document.getElementById("alerts-body");
    if (!data.alerts.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="muted">No security alerts logged yet.</td></tr>';
    } else {
      tbody.innerHTML = data.alerts
        .map(
          (a) => `
          <tr>
            <td>${escapeHtml(a.timestamp)}</td>
            <td><span class="sev sev-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
            <td><strong>${escapeHtml(a.event_type)}</strong></td>
            <td>${escapeHtml(a.ip)}</td>
            <td>${escapeHtml(a.details)}</td>
          </tr>`
        )
        .join("");
    }

    // Populate Blocked IPs
    const blockedList = document.getElementById("blocked-list");
    if (!data.blocked_ips.length) {
      blockedList.innerHTML = '<li class="muted">No IPs blocked yet.</li>';
    } else {
      blockedList.innerHTML = data.blocked_ips
        .map(
          (b) => `
          <li>
            <div>
              <strong>${escapeHtml(b.ip)}</strong><br />
              <small class="muted">${escapeHtml(b.reason)} (${escapeHtml(b.blocked_at)})</small>
            </div>
            <button class="btn secondary" onclick="unblockIp('${escapeHtml(b.ip)}')">Unblock</button>
          </li>`
        )
        .join("");
    }

    // Load settings form once so typing is not overwritten during auto-refresh
    if (!settingsLoaded && data.settings) {
      document.getElementById("setting-email-enabled").checked =
        data.settings.email_alerts_enabled === "true";
      document.getElementById("setting-receiver").value =
        data.settings.alert_receiver || "";
      document.getElementById("setting-threshold").value =
        data.settings.max_failed_attempts || 3;
      settingsLoaded = true;
    }
  } catch (err) {
    console.error("Failed to load dashboard:", err);
  }
}

async function simulateAttack(attackType) {
  const status = document.getElementById("sim-status");
  status.textContent = "Running simulation...";
  status.className = "status-text";

  const res = await fetch("/api/simulate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ attack_type: attackType }),
  });
  const data = await res.json();
  status.textContent = data.message || "Done.";
  status.className = "status-text success";
  loadDashboard();
}

async function unblockIp(ip) {
  await fetch("/api/unblock", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ip }),
  });
  loadDashboard();
}

async function clearAlerts() {
  if (!confirm("Clear all logged alerts?")) return;
  await fetch("/api/clear-alerts", { method: "POST" });
  loadDashboard();
}

document.getElementById("settings-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const status = document.getElementById("settings-status");
  const payload = {
    email_alerts_enabled: document.getElementById("setting-email-enabled").checked,
    alert_receiver: document.getElementById("setting-receiver").value,
    max_failed_attempts: Number(document.getElementById("setting-threshold").value),
  };

  const res = await fetch("/api/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  status.textContent = data.message;
  status.className = res.ok ? "status-text success" : "status-text error";
  loadDashboard();
});

document.getElementById("test-email-btn").addEventListener("click", async () => {
  const status = document.getElementById("settings-status");
  status.textContent = "Sending test email to Gmail...";
  status.className = "status-text";

  const res = await fetch("/api/test-email", { method: "POST" });
  const data = await res.json();
  status.textContent = data.message;
  status.className = data.ok ? "status-text success" : "status-text error";
});

loadDashboard();
setInterval(loadDashboard, 5000);