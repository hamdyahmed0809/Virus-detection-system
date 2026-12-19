let currentUser = null;
let cachedScans = [];
let selectedScanId = null;

async function api(url, options = {}) {
  const res = await fetch(url, { credentials: "include", ...options });
  if (res.status === 401) {
    showLogin();
    throw new Error("Unauthorized");
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || "Request failed");
  }
  const ct = res.headers.get("content-type") || "";
  return ct.includes("application/json") ? res.json() : res;
}

function isAdminUser() {
  return currentUser && currentUser.role === "admin";
}

function formatBytes(bytes) {
  const b = Number(bytes || 0);
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / (1024 * 1024)).toFixed(2)} MB`;
}

function setAuthMode(mode) {
  const isLogin = mode === "login";
  document.getElementById("login-form").classList.toggle("hidden", !isLogin);
  document.getElementById("signup-form").classList.toggle("hidden", isLogin);
  document.getElementById("mode-login-btn").className = isLogin
    ? "btn btn-primary sm full"
    : "btn btn-ghost sm full";
  document.getElementById("mode-signup-btn").className = !isLogin
    ? "btn btn-primary sm full"
    : "btn btn-ghost sm full";
  document.getElementById("login-error").classList.add("hidden");
  document.getElementById("signup-error").classList.add("hidden");
}

document.getElementById("mode-login-btn").addEventListener("click", () => setAuthMode("login"));
document.getElementById("mode-signup-btn").addEventListener("click", () => setAuthMode("signup"));

function clearAuthForms() {
  const loginForm = document.getElementById("login-form");
  const signupForm = document.getElementById("signup-form");
  if (loginForm) loginForm.reset();
  if (signupForm) signupForm.reset();
  ["login-username", "login-password", "signup-username", "signup-email", "signup-password"].forEach(
    (id) => {
      const el = document.getElementById(id);
      if (el) el.value = "";
    }
  );
  document.getElementById("login-error").classList.add("hidden");
  document.getElementById("signup-error").classList.add("hidden");
}

function showLogin() {
  currentUser = null;
  cachedScans = [];
  selectedScanId = null;
  sessionStorage.removeItem("vds_active_session");
  clearAuthForms();
  setAuthMode("login");
  document.getElementById("login-view").classList.remove("hidden");
  document.getElementById("app-shell").classList.add("hidden");
  document.getElementById("profile-modal").classList.add("hidden");
}

function showApp(user) {
  currentUser = user;
  const admin = isAdminUser();
  document.getElementById("user-name").textContent = user.full_name || user.username;
  document.getElementById("user-role").textContent = user.role;
  document.getElementById("sidebar-sub").textContent = admin
    ? "SOC Admin Console"
    : "User Security Portal";

  document.querySelectorAll("[data-admin-only='true']").forEach((el) => {
    el.classList.toggle("hidden", !admin);
  });

  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("app-shell").classList.remove("hidden");
  switchTab("overview");
  loadAll();
}

const PAGE_SUBTITLES = {
  overview: "Overview of file scans and protection status.",
  scanner: "Upload Windows PE or PDF files for safe static inspection.",
  details: "Detailed verdict, reasons, and recommended handling actions.",
  reports: "Downloadable PDF security reports for scanned files.",
  blocklist: "Admin controls global blocks; users manage only their own personal blocks.",
  incidents: "Review flagged or suspicious files and assign final Safe/Malicious verdicts.",
  quarantine: "Manage isolated files outside web root with administrator approval.",
  governance: "Manage internal SHA-256 blocklist and view system audit logs.",
};

function switchTab(tabId) {
  const btn = document.querySelector(`.nav-item[data-tab="${tabId}"]`);
  if (!btn || btn.classList.contains("hidden")) {
    tabId = "overview";
  }
  document.querySelectorAll(".nav-item").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabId);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tabId}`);
  });

  const activeBtn = document.querySelector(`.nav-item[data-tab="${tabId}"]`);
  const label = activeBtn ? activeBtn.childNodes[0].textContent.trim() : "Dashboard";
  document.getElementById("page-title").textContent = label || "Dashboard";
  document.getElementById("page-subtitle").textContent = PAGE_SUBTITLES[tabId] || "";

  if (tabId === "details") syncDetailsView();
  if (tabId === "reports") renderReportsTable();
  if (tabId === "blocklist") loadUserBlocklist();
  if (tabId === "incidents" && isAdminUser()) loadIncidents();
  if (tabId === "quarantine" && isAdminUser()) loadQuarantine();
  if (tabId === "governance" && isAdminUser()) loadGovernance();
}

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("login-error");
  errEl.classList.add("hidden");
  try {
    const user = await api("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: document.getElementById("login-username").value,
        password: document.getElementById("login-password").value,
      }),
    });
    sessionStorage.setItem("vds_active_session", "1");
    clearAuthForms();
    showApp(user);
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
});

document.getElementById("signup-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("signup-error");
  errEl.classList.add("hidden");
  try {
    const user = await api("/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username: document.getElementById("signup-username").value,
        email: document.getElementById("signup-email").value,
        password: document.getElementById("signup-password").value,
      }),
    });
    sessionStorage.setItem("vds_active_session", "1");
    e.target.reset();
    showApp(user);
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
});

document.getElementById("logout-btn").addEventListener("click", async () => {
  await api("/api/auth/logout", { method: "POST" }).catch(() => {});
  clearAuthForms();
  showLogin();
});

// Profile & Change Password modal
document.getElementById("profile-btn").addEventListener("click", async () => {
  try {
    const me = await api("/api/auth/me");
    currentUser = me;
    document.getElementById("prof-username").textContent = me.username;
    document.getElementById("prof-email").textContent = me.email || "-";
    document.getElementById("prof-fullname").textContent = me.full_name || "-";
    document.getElementById("prof-role").textContent = me.role;
    document.getElementById("prof-scans").textContent = me.total_scans ?? 0;
    document.getElementById("prof-last-login").textContent = me.last_login_at
      ? new Date(me.last_login_at).toLocaleString()
      : "-";
    document.getElementById("prof-created").textContent = me.created_at
      ? new Date(me.created_at).toLocaleDateString()
      : "-";
    document.getElementById("cp-msg").className = "hidden";
    document.getElementById("change-password-form").reset();
    document.getElementById("profile-modal").classList.remove("hidden");
  } catch (err) {
    alert(err.message);
  }
});

document.getElementById("profile-close-btn").addEventListener("click", () => {
  document.getElementById("profile-modal").classList.add("hidden");
});
document.getElementById("profile-modal").addEventListener("click", (e) => {
  if (e.target.id === "profile-modal") {
    document.getElementById("profile-modal").classList.add("hidden");
  }
});

document.getElementById("change-password-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const msgEl = document.getElementById("cp-msg");
  const cur = document.getElementById("cp-current").value;
  const nw = document.getElementById("cp-new").value;
  const cfm = document.getElementById("cp-confirm").value;

  if (nw !== cfm) {
    msgEl.textContent = "New password and confirmation do not match.";
    msgEl.className = "error-msg";
    return;
  }

  try {
    await api("/api/auth/change-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ current_password: cur, new_password: nw }),
    });
    e.target.reset();
    msgEl.textContent = "Password updated successfully.";
    msgEl.className = "ok-msg";
  } catch (err) {
    msgEl.textContent = err.message;
    msgEl.className = "error-msg";
  }
});

async function loadAll() {
  const tasks = [loadDashboard(), loadScans(), loadUserBlocklist()];
  if (isAdminUser() && document.getElementById("tab-governance")?.classList.contains("active")) {
    tasks.push(loadGovernance());
  }
  await Promise.all(tasks);
}

function verdictLabel(v, admin) {
  if (admin) return v;
  if (v === "Benign") return "Benign";
  if (v === "Malicious") return "Malicious";
  return "Pending Admin Review";
}

async function loadDashboard() {
  const data = await api("/api/dashboard");
  const t = data.totals;
  const vc = data.verdict_counts;
  const admin = data.role === "admin";

  // Top KPI strip
  if (admin) {
    document.getElementById("overview-kpis").innerHTML = `
      <div class="kpi-card"><div class="kpi-label">TOTAL USERS</div><div class="kpi-value">${t.total_users || 0}</div></div>
      <div class="kpi-card"><div class="kpi-label">TOTAL SCANS</div><div class="kpi-value">${t.scans}</div></div>
      <div class="kpi-card"><div class="kpi-label">BENIGN (SAFE)</div><div class="kpi-value">${t.benign || 0}</div></div>
      <div class="kpi-card"><div class="kpi-label">SUSPICIOUS / UNCERTAIN</div><div class="kpi-value">${t.under_review || 0}</div></div>
      <div class="kpi-card"><div class="kpi-label">MALICIOUS</div><div class="kpi-value">${t.malicious || 0}</div></div>
      <div class="kpi-card"><div class="kpi-label">OPEN INCIDENTS</div><div class="kpi-value">${t.open_incidents || 0}</div></div>
      <div class="kpi-card"><div class="kpi-label">QUARANTINED FILES</div><div class="kpi-value">${t.quarantined || 0}</div></div>
      <div class="kpi-card"><div class="kpi-label">BLOCKED HASHES</div><div class="kpi-value">${t.blocklisted_hashes || 0}</div></div>
    `;
    const incBadge = document.getElementById("nav-incident-badge");
    const openCnt = t.open_incidents || 0;
    incBadge.textContent = openCnt;
    incBadge.classList.toggle("hidden", openCnt === 0);
  } else {
    document.getElementById("overview-kpis").innerHTML = `
      <div class="kpi-card"><div class="kpi-label">MY SCANS</div><div class="kpi-value">${t.scans}</div></div>
      <div class="kpi-card"><div class="kpi-label">SAFE (BENIGN)</div><div class="kpi-value">${t.benign || 0}</div></div>
      <div class="kpi-card"><div class="kpi-label">PENDING ADMIN REVIEW</div><div class="kpi-value">${t.under_review || 0}</div></div>
      <div class="kpi-card"><div class="kpi-label">THREATS DETECTED</div><div class="kpi-value">${t.malicious || 0}</div></div>
    `;
  }

  // Grid columns & admin-only dashboard panels
  document.getElementById("dash-middle-grid").className = admin ? "dash-grid cols-2" : "dash-grid";
  document.getElementById("dash-bottom-grid").className = admin ? "dash-grid cols-2" : "dash-grid";
  document.getElementById("dash-users-card").classList.toggle("hidden", !admin);
  document.getElementById("dash-incidents-card").classList.toggle("hidden", !admin);

  // Scan Verdict Distribution bars
  const total = Math.max(t.scans, 1);
  const reviewCnt = (vc.Suspicious || 0) + (vc.Uncertain || 0);
  const bars = [
    ["Benign (Safe)", vc.Benign || 0, "ok"],
    ["Suspicious / Review", reviewCnt, "warn"],
    ["Malicious", vc.Malicious || 0, "danger"],
  ];
  document.getElementById("verdict-bars").innerHTML = bars
    .map(([name, cnt, cls]) => {
      const pct = t.scans ? Math.round((cnt / total) * 100) : 0;
      return `<div class="bar-row">
        <span class="bar-name">${name}</span>
        <div class="bar-track"><div class="bar-fill ${cls}" style="width:${pct}%"></div></div>
        <span class="bar-stat">${cnt} (${pct}%)</span>
      </div>`;
    })
    .join("");

  // Admin: Platform User Accounts panel
  if (admin) {
    const users = data.users || [];
    document.getElementById("dash-users-body").innerHTML = users.length
      ? users
          .map(
            (u) => `<tr>
              <td><strong>${escapeHtml(u.full_name || u.username)}</strong><div class="file-sub">@${escapeHtml(u.username)}</div></td>
              <td>${escapeHtml(u.email)}</td>
              <td><span class="badge role">${escapeHtml(u.role)}</span></td>
              <td>${u.total_scans}</td>
              <td class="muted">${u.last_login_at ? new Date(u.last_login_at).toLocaleString() : "Never"}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="5" class="muted">No accounts registered.</td></tr>`;

    const incRows = data.recent_incidents || [];
    document.getElementById("dash-incidents-body").innerHTML = incRows.length
      ? incRows
          .map(
            (i) => `<tr>
              <td>${escapeHtml(i.filename)}</td>
              <td><span class="badge ${i.verdict}">${i.verdict}</span></td>
              <td>${escapeHtml(i.severity.toLowerCase())}</td>
              <td><span class="badge ${i.status}">${escapeHtml(i.status)}</span></td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="muted">No incidents logged yet.</td></tr>`;
  }

  // Recent Scans table
  document.getElementById("recent-scans-head").innerHTML = admin
    ? "<th>FILE</th><th>TYPE</th><th>VERDICT</th><th>RISK SCORE</th><th></th>"
    : "<th>FILE</th><th>TYPE</th><th>VERDICT</th><th></th>";

  document.getElementById("recent-scans-body").innerHTML = data.recent_scans.length
    ? data.recent_scans
        .map((s) => {
          const typePill = `<span class="badge type-pill">${s.detected_family.toUpperCase()}</span>`;
          const fileCell = `<div class="file-main">${escapeHtml(s.filename)}</div><div class="file-sub">${formatBytes(s.file_size)}</div>`;
          const actionCell = `<button class="btn btn-ghost sm" onclick="inspectScan('${s.id}')">Details</button>`;
          return admin
            ? `<tr>
                <td>${fileCell}</td>
                <td>${typePill}</td>
                <td><span class="badge ${s.verdict}">${s.verdict}</span></td>
                <td>${((s.risk_score || 0) * 100).toFixed(1)}%</td>
                <td>${actionCell}</td>
              </tr>`
            : `<tr>
                <td>${fileCell}</td>
                <td>${typePill}</td>
                <td><span class="badge ${s.verdict}">${verdictLabel(s.verdict, false)}</span></td>
                <td>${actionCell}</td>
              </tr>`;
        })
        .join("")
    : `<tr><td colspan="${admin ? 5 : 4}" class="muted">No scans yet. Click "Scan File" to start.</td></tr>`;
}

async function loadScans() {
  cachedScans = await api("/api/scans");
  const admin = isAdminUser();

  document.getElementById("all-scans-head").innerHTML = admin
    ? "<th>FILE</th><th>USER</th><th>TYPE</th><th>VERDICT</th><th>RISK</th><th>TIME</th><th>INSPECT</th>"
    : "<th>FILE</th><th>TYPE</th><th>VERDICT</th><th>HANDLING</th><th>TIME</th><th>INSPECT</th>";

  document.getElementById("all-scans-body").innerHTML = cachedScans.length
    ? cachedScans
        .map((s) =>
          admin
            ? `<tr>
                <td><div class="file-main">${escapeHtml(s.filename)}</div><div class="file-sub">${formatBytes(s.file_size)}</div></td>
                <td>${escapeHtml(s.uploaded_by)}</td>
                <td><span class="badge type-pill">${s.detected_family.toUpperCase()}</span></td>
                <td><span class="badge ${s.verdict}">${s.verdict}</span></td>
                <td>${((s.risk_score || 0) * 100).toFixed(1)}%</td>
                <td class="muted">${new Date(s.created_at).toLocaleString()}</td>
                <td>
                  <div class="action-group">
                    <button class="btn btn-ghost sm" onclick="inspectScan('${s.id}')">Details</button>
                    <button class="btn ${s.is_blocked ? "btn-ok" : "btn-danger"} sm" onclick="toggleScanBlock('${s.id}', ${!s.is_blocked})">${s.is_blocked ? "Unblock" : "Block"}</button>
                  </div>
                </td>
              </tr>`
            : `<tr>
                <td><div class="file-main">${escapeHtml(s.filename)}</div><div class="file-sub">${formatBytes(s.file_size)}</div></td>
                <td><span class="badge type-pill">${s.detected_family.toUpperCase()}</span></td>
                <td><span class="badge ${s.verdict}">${verdictLabel(s.verdict, false)}</span></td>
                <td>${escapeHtml(s.response_action)}</td>
                <td class="muted">${new Date(s.created_at).toLocaleString()}</td>
                <td>
                  <div class="action-group">
                    <button class="btn btn-ghost sm" onclick="inspectScan('${s.id}')">Details</button>
                    ${
                      s.blocked_by_admin
                        ? `<span class="badge Malicious">Blocked by Admin</span>`
                        : `<button class="btn ${s.blocked_by_user ? "btn-ok" : "btn-danger"} sm" onclick="toggleScanBlock('${s.id}', ${!s.blocked_by_user})">${s.blocked_by_user ? "Unblock" : "Block"}</button>`
                    }
                  </div>
                </td>
              </tr>`
        )
        .join("")
    : `<tr><td colspan="${admin ? 7 : 6}" class="muted">No scan history recorded.</td></tr>`;

  // Keep selector & reports synced
  const sel = document.getElementById("details-scan-select");
  sel.innerHTML = cachedScans.length
    ? cachedScans
        .map(
          (s) =>
            `<option value="${s.id}">${escapeHtml(s.filename)} (${s.verdict})</option>`
        )
        .join("")
    : `<option value="">No scans available</option>`;

  if (selectedScanId && cachedScans.some((s) => s.id === selectedScanId)) {
    sel.value = selectedScanId;
  } else if (cachedScans.length) {
    selectedScanId = cachedScans[0].id;
    sel.value = selectedScanId;
  } else {
    selectedScanId = null;
  }

  renderReportsTable();
}

document.getElementById("details-scan-select").addEventListener("change", (e) => {
  if (e.target.value) inspectScan(e.target.value);
});

function syncDetailsView() {
  if (!cachedScans.length) {
    document.getElementById("details-empty").classList.remove("hidden");
    document.getElementById("scan-result-panel").classList.add("hidden");
    return;
  }
  document.getElementById("details-empty").classList.add("hidden");
  const target = cachedScans.find((s) => s.id === selectedScanId) || cachedScans[0];
  selectedScanId = target.id;
  document.getElementById("details-scan-select").value = target.id;
  renderScanDetails(target);
}

function renderReportsTable() {
  document.getElementById("reports-body").innerHTML = cachedScans.length
    ? cachedScans
        .map(
          (s) => `<tr>
            <td><div class="file-main">${escapeHtml(s.filename)}</div><div class="file-sub">${formatBytes(s.file_size)}</div></td>
            <td><span class="badge type-pill">${s.detected_family.toUpperCase()}</span></td>
            <td><span class="badge ${s.verdict}">${verdictLabel(s.verdict, isAdminUser())}</span></td>
            <td>${escapeHtml(s.response_action)}</td>
            <td class="muted">${new Date(s.created_at).toLocaleString()}</td>
            <td>
              <div class="action-group">
                <a class="btn btn-primary sm" href="/api/reports/${s.id}/pdf" target="_blank">Download PDF</a>
                <button class="btn btn-ghost sm" onclick="inspectScan('${s.id}')">Details</button>
              </div>
            </td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="6" class="muted">No reports generated yet.</td></tr>`;
}

async function uploadFile(file) {
  if (!file) return;
  switchTab("scanner");
  const statusEl = document.getElementById("scan-status");
  statusEl.textContent = `Analyzing ${file.name} securely (without executing)...`;
  statusEl.classList.remove("hidden");

  const form = new FormData();
  form.append("file", file);

  try {
    const scan = await api("/api/scans/upload", { method: "POST", body: form });
    statusEl.classList.add("hidden");
    selectedScanId = scan.id;
    await loadAll();
    switchTab("details");
    renderScanDetails(scan);
  } catch (err) {
    statusEl.textContent = `Scan rejected: ${err.message}`;
  }
}

async function inspectScan(scanId) {
  const scan = await api(`/api/scans/${scanId}`);
  selectedScanId = scan.id;
  switchTab("details");
  renderScanDetails(scan);
}

function renderScanDetails(s) {
  const admin = isAdminUser();
  const findings = s.user_findings || {};

  document.getElementById("details-empty").classList.add("hidden");
  document.getElementById("scan-result-panel").classList.remove("hidden");

  const banner = document.getElementById("res-status-banner");
  banner.className = `verdict-banner ${s.verdict}`;
  document.getElementById("res-status-title").textContent = findings.status_title || s.verdict;
  document.getElementById("res-status-message").textContent = findings.status_message || s.response_action;

  const badge = document.getElementById("res-verdict-badge");
  badge.textContent = verdictLabel(s.verdict, admin);
  badge.className = `badge ${s.verdict}`;

  document.getElementById("res-filename").textContent = s.filename;
  document.getElementById("res-format").textContent = s.detected_format;
  document.getElementById("res-ext-check").textContent = s.extension_mismatch ? "Mismatch Detected" : "Valid";
  document.getElementById("res-sha256").textContent = s.sha256;
  document.getElementById("res-action").textContent = s.response_action;
  document.getElementById("res-pdf-link").href = `/api/reports/${s.id}/pdf`;

  const reasons = findings.reasons || [];
  document.getElementById("res-reasons-list").innerHTML = reasons.length
    ? reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")
    : `<li class="muted">No additional structural notes recorded.</li>`;

  const actions = findings.recommended_actions || [];
  document.getElementById("res-actions-list").innerHTML = actions.length
    ? actions.map((a) => `<li>${escapeHtml(a)}</li>`).join("")
    : `<li class="muted">Follow standard file handling guidelines.</li>`;

  document.querySelectorAll(".admin-metric").forEach((el) => el.classList.toggle("hidden", !admin));
  const diagRow = document.getElementById("res-admin-diagnostics");
  diagRow.classList.toggle("hidden", !admin);

  const blockBadge = document.getElementById("res-block-badge");
  const blockBtn = document.getElementById("res-block-toggle-btn");
  if (admin) {
    const blocked = Boolean(s.blocked_by_admin ?? s.is_blocked);
    blockBadge.textContent = blocked ? "Blocked (Global)" : "Not Blocked";
    blockBadge.className = `badge ${blocked ? "Malicious" : "Benign"}`;
    blockBtn.classList.remove("hidden");
    blockBtn.textContent = blocked ? "Unblock Globally" : "Block Globally";
    blockBtn.className = `btn ${blocked ? "btn-ok" : "btn-danger"} sm`;
    blockBtn.onclick = () => toggleShaBlock(s.sha256, s.filename, !blocked);
  } else if (s.blocked_by_admin) {
    blockBadge.textContent = "Blocked by Admin (Locked)";
    blockBadge.className = "badge Malicious";
    blockBtn.classList.add("hidden");
    blockBtn.onclick = null;
  } else {
    const userBlocked = Boolean(s.blocked_by_user);
    blockBadge.textContent = userBlocked ? "Blocked (My List)" : "Not Blocked";
    blockBadge.className = `badge ${userBlocked ? "Malicious" : "Benign"}`;
    blockBtn.classList.remove("hidden");
    blockBtn.textContent = userBlocked ? "Unblock" : "Block for Me";
    blockBtn.className = `btn ${userBlocked ? "btn-ok" : "btn-danger"} sm`;
    blockBtn.onclick = () => toggleShaBlock(s.sha256, s.filename, !userBlocked);
  }

  if (admin) {
    document.getElementById("res-risk").textContent = `${((s.risk_score || 0) * 100).toFixed(2)}%`;
    document.getElementById("res-conf").textContent = `${((s.confidence || 0) * 100).toFixed(1)}% conf · ${((s.model_disagreement || 0) * 100).toFixed(1)}% diff`;

    const scores = Object.entries(s.model_scores || {});
    document.getElementById("res-model-bars").innerHTML = scores
      .map(([name, val]) => {
        const pct = Math.round(val * 100);
        const cls = pct >= 70 ? "danger" : pct >= 40 ? "warn" : "ok";
        return `<div class="bar-row vertical">
          <div class="bar-label"><span>${escapeHtml(name)}</span><span>${(val * 100).toFixed(2)}%</span></div>
          <div class="bar-track"><div class="bar-fill ${cls}" style="width:${pct}%"></div></div>
        </div>`;
      })
      .join("");

    const inds = Object.entries(s.static_indicators || {});
    document.getElementById("res-static-list").innerHTML = inds
      .map(([k, v]) => {
        const valText = typeof v === "object" ? JSON.stringify(v) : String(v);
        return `<div class="kv-row"><span>${escapeHtml(k)}</span><span>${escapeHtml(valText.slice(0, 90))}</span></div>`;
      })
      .join("");
  }
}

async function loadIncidents() {
  const rows = await api("/api/incidents");
  document.getElementById("incidents-body").innerHTML = rows.length
    ? rows
        .map(
          (i) => `<tr>
            <td>#${i.id}</td>
            <td>${escapeHtml(i.filename)}</td>
            <td>${escapeHtml(i.uploaded_by || "-")}</td>
            <td><span class="badge ${i.verdict}">${i.verdict}</span></td>
            <td><span class="badge ${i.severity}">${i.severity}</span></td>
            <td><span class="badge ${i.status}">${i.status}</span></td>
            <td>${escapeHtml(i.reviewed_by || "-")}</td>
            <td>
              <div class="action-group">
                <button class="btn btn-ok sm" onclick="decideIncident(${i.id}, 'MarkSafe')">Mark Safe</button>
                <button class="btn btn-danger sm" onclick="decideIncident(${i.id}, 'MarkMalicious')">Confirm Malicious</button>
              </div>
            </td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="8" class="muted">No incidents created.</td></tr>`;
}

async function decideIncident(id, statusVal) {
  await api(`/api/incidents/${id}/review`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      status: statusVal,
      notes: statusVal === "MarkSafe" ? "Approved Safe by Administrator" : "Confirmed Malicious by Administrator",
    }),
  });
  loadIncidents();
  loadAll();
}

async function loadQuarantine() {
  const items = await api("/api/quarantine");
  document.getElementById("quarantine-body").innerHTML = items.length
    ? items
        .map(
          (q) => `<tr>
            <td>${escapeHtml(q.original_filename)}</td>
            <td>${escapeHtml(q.uploaded_by || "-")}</td>
            <td><code>${q.sha256.slice(0, 16)}...</code></td>
            <td><span class="badge ${q.verdict}">${q.verdict}</span></td>
            <td>${escapeHtml(q.status)}</td>
            <td>${escapeHtml(q.approval_status)}${q.approved_by ? ` (${escapeHtml(q.approved_by)})` : ""}</td>
            <td>
              <div class="action-group">
                ${
                  q.status === "Quarantined"
                    ? `<button class="btn btn-ok sm" onclick="quarantineAction(${q.id}, 'restore')">Restore (Safe)</button>
                       <button class="btn btn-danger sm" onclick="quarantineAction(${q.id}, 'delete')">Delete</button>`
                    : `<span class="muted">${escapeHtml(q.status)}</span>`
                }
                <button class="btn ${q.is_blocked ? "btn-ok" : "btn-danger"} sm" onclick="toggleQuarantineBlock('${q.sha256}', ${q.id}, ${!q.is_blocked})">${q.is_blocked ? "Unblock" : "Block"}</button>
              </div>
            </td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="7" class="muted">Quarantine center is empty.</td></tr>`;
}

async function quarantineAction(id, action) {
  await api(`/api/quarantine/${id}/${action}`, { method: "POST" });
  loadQuarantine();
  loadAll();
}

function blockApiBase() {
  return isAdminUser() ? "/api/blocklist" : "/api/user/blocklist";
}

function renderBlockRows(tbodyId, blocks, emptyColspan = 5) {
  const admin = isAdminUser();
  document.getElementById(tbodyId).innerHTML = blocks.length
    ? blocks
        .map((b) => {
          const lockedByAdmin = !admin && Boolean(b.blocked_by_admin);
          let statusBadge = `<span class="badge ${b.is_active ? "Malicious" : "Benign"}">${b.is_active ? "Blocked" : "Unblocked"}</span>`;
          if (lockedByAdmin) {
            statusBadge = `<span class="badge Malicious">Blocked by Admin</span>`;
          }
          const controlHtml = lockedByAdmin
            ? `<span class="muted">Admin Lock</span>`
            : b.is_active
              ? `<button class="btn btn-ok sm" onclick="unblockEntry(${b.id})">Unblock</button>`
              : `<button class="btn btn-danger sm" onclick="reblockEntry(${b.id})">Block</button>`;
          return `<tr>
            <td>
              ${b.filename ? `<div class="file-main">${escapeHtml(b.filename)}</div>` : ""}
              <code title="${escapeHtml(b.sha256)}">${b.sha256.slice(0, 16)}...</code>
            </td>
            <td>${statusBadge}</td>
            <td>${escapeHtml(b.reason)}</td>
            <td>${escapeHtml(b.added_by)}</td>
            <td>${controlHtml}</td>
          </tr>`;
        })
        .join("")
    : `<tr><td colspan="${emptyColspan}" class="muted">No files or hashes in blocklist yet.</td></tr>`;
}

async function toggleShaBlock(sha256, label, shouldBlock) {
  const base = blockApiBase();
  try {
    if (shouldBlock) {
      await api(base, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sha256,
          reason: `Blocked by ${currentUser?.username || "user"} (${label || "scanned file"})`,
        }),
      });
    } else {
      await api(`${base}/unblock`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sha256 }),
      });
    }
    await loadAll();
    if (selectedScanId) {
      const updated = cachedScans.find((s) => s.id === selectedScanId);
      if (updated) renderScanDetails(updated);
    }
  } catch (err) {
    alert(err.message);
  }
}

function toggleScanBlock(scanId, shouldBlock) {
  const s = cachedScans.find((x) => x.id === scanId);
  if (!s) return;
  toggleShaBlock(s.sha256, s.filename, shouldBlock);
}

function toggleQuarantineBlock(sha256, itemId, shouldBlock) {
  toggleShaBlock(sha256, `Quarantine #${itemId}`, shouldBlock);
}

async function loadUserBlocklist() {
  const url = isAdminUser() ? "/api/blocklist?include_inactive=true" : "/api/user/blocklist";
  const blocks = await api(url);
  renderBlockRows("user-blocklist-body", blocks, 5);
}

async function loadGovernance() {
  const [blocks, audits] = await Promise.all([api("/api/blocklist?include_inactive=true"), api("/api/audit")]);
  renderBlockRows("blocklist-body", blocks, 5);

  document.getElementById("audit-body").innerHTML = audits
    .map(
      (a) => `<tr>
        <td>${escapeHtml(a.actor)}</td>
        <td><strong>${escapeHtml(a.action)}</strong></td>
        <td>${escapeHtml(a.target_type)}:${escapeHtml(a.target_id.slice(0, 10))}</td>
        <td>${escapeHtml(a.outcome)}</td>
        <td class="muted">${new Date(a.created_at).toLocaleTimeString()}</td>
      </tr>`
    )
    .join("");
}

function showBlockFeedback(msg, isError = false, elId = "blocklist-feedback") {
  const el = document.getElementById(elId);
  if (!el) return;
  el.textContent = msg;
  el.style.color = isError ? "#f87171" : "#34d399";
  el.classList.remove("hidden");
}

document.getElementById("user-blocklist-file-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fileInput = document.getElementById("user-block-file-input");
  const f = fileInput.files[0];
  if (!f) return;
  const form = new FormData();
  form.append("file", f);
  form.append(
    "reason",
    document.getElementById("user-block-file-reason").value.trim() || `Blocked manually by ${currentUser?.username || "user"}`
  );
  try {
    const res = await api(`${blockApiBase()}/file`, { method: "POST", body: form });
    e.target.reset();
    showBlockFeedback(`Blocked ${res.filename} (SHA-256: ${res.sha256.slice(0, 16)}...)`, false, "user-blocklist-feedback");
    await loadAll();
  } catch (err) {
    showBlockFeedback(err.message, true, "user-blocklist-feedback");
  }
});

document.getElementById("user-blocklist-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const sha = document.getElementById("user-block-sha").value;
    await api(blockApiBase(), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        sha256: sha,
        reason: document.getElementById("user-block-reason").value,
      }),
    });
    e.target.reset();
    showBlockFeedback(`Blocked SHA-256 ${sha.trim().slice(0, 16)}...`, false, "user-blocklist-feedback");
    await loadAll();
  } catch (err) {
    showBlockFeedback(err.message, true, "user-blocklist-feedback");
  }
});

document.getElementById("blocklist-file-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fileInput = document.getElementById("block-file-input");
  const f = fileInput.files[0];
  if (!f) return;
  const form = new FormData();
  form.append("file", f);
  form.append("reason", document.getElementById("block-file-reason").value.trim() || "Blocked manually by admin");
  try {
    const res = await api("/api/blocklist/file", { method: "POST", body: form });
    e.target.reset();
    showBlockFeedback(`Blocked ${res.filename} (SHA-256: ${res.sha256.slice(0, 16)}...)`);
    await loadAll();
  } catch (err) {
    showBlockFeedback(err.message, true);
  }
});

document.getElementById("blocklist-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const sha = document.getElementById("block-sha").value;
    await api("/api/blocklist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        sha256: sha,
        reason: document.getElementById("block-reason").value,
      }),
    });
    e.target.reset();
    showBlockFeedback(`Blocked SHA-256 ${sha.trim().slice(0, 16)}...`);
    await loadAll();
  } catch (err) {
    showBlockFeedback(err.message, true);
  }
});

async function unblockEntry(id) {
  await api(`${blockApiBase()}/${id}/unblock`, { method: "POST" });
  showBlockFeedback("File unblocked cleanly.");
  showBlockFeedback("File unblocked cleanly.", false, "user-blocklist-feedback");
  await loadAll();
}

async function reblockEntry(id) {
  await api(`${blockApiBase()}/${id}/block`, { method: "POST" });
  showBlockFeedback("File blocked again.");
  showBlockFeedback("File blocked again.", false, "user-blocklist-feedback");
  await loadAll();
}

async function removeBlock(id) {
  await unblockEntry(id);
}

// Upload listeners
document.getElementById("scan-submit-btn").addEventListener("click", () => {
  const f = document.getElementById("scan-file-input").files[0];
  uploadFile(f);
});
const qInput = document.getElementById("quick-file-input");
const qDrop = document.getElementById("quick-dropzone");
document.getElementById("quick-browse-btn").addEventListener("click", () => qInput.click());
qInput.addEventListener("change", () => uploadFile(qInput.files[0]));
qDrop.addEventListener("dragover", (e) => { e.preventDefault(); qDrop.classList.add("dragover"); });
qDrop.addEventListener("dragleave", () => qDrop.classList.remove("dragover"));
qDrop.addEventListener("drop", (e) => {
  e.preventDefault();
  qDrop.classList.remove("dragover");
  if (e.dataTransfer.files[0]) uploadFile(e.dataTransfer.files[0]);
});

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// Require fresh login whenever the tab/browser or server program is exited and reopened
if (!sessionStorage.getItem("vds_active_session")) {
  fetch("/api/auth/logout", { method: "POST", credentials: "include" }).catch(() => {});
  showLogin();
} else {
  api("/api/auth/me").then(showApp).catch(() => showLogin());
}
