/**
 * dashboard.js — Dashboard initialization, status rendering, UI orchestration
 */

import { loadStoredTokens, clearTokens, apiGet, apiPost, apiPut, apiDelete } from "./api.js";
import {
  initEncryptionKey, isKeyReady,
  uploadFile, listFiles, downloadAndDecrypt, deleteFile,
  formatBytes, formatDate, getFileIcon
} from "./files.js";

// ── Auth Guard ────────────────────────────────────────────────────────────────
if (!loadStoredTokens()) {
  window.location.href = "/index.html";
}

// ── State ─────────────────────────────────────────────────────────────────────
let currentUser = null;
let currentFiles = [];
let encKeyReady = false;

// ── Init ──────────────────────────────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", async () => {
  await initDashboard();
  setupEventListeners();
  startAutoRefresh();
});

async function initDashboard() {
  showLoading(true);
  try {
    // Fetch user profile
    const meRes = await apiGet("/auth/me");
    if (!meRes.ok) { logout(); return; }
    currentUser = await meRes.json();

    // Try to init encryption key from session
    const pwd = sessionStorage.getItem("dms_pwd_session");
    if (pwd && currentUser.key_salt) {
      await initEncryptionKey(pwd, currentUser.key_salt);
      sessionStorage.removeItem("dms_pwd_session"); // Clear password from session
      encKeyReady = true;
    } else {
      // Key not available — user needs to re-enter password
      showPasswordModal();
    }

    renderUserInfo();
    await refreshStatus();
    await refreshFiles();
  } catch (err) {
    console.error("Dashboard init error:", err);
    showToast("Failed to load dashboard", "error");
  } finally {
    showLoading(false);
  }
}

// ── User Info ─────────────────────────────────────────────────────────────────
function renderUserInfo() {
  if (!currentUser) return;
  document.getElementById("user-email").textContent = currentUser.email;
  document.getElementById("user-initials").textContent =
    currentUser.email.slice(0, 2).toUpperCase();
}

// ── Status Panel ──────────────────────────────────────────────────────────────
async function refreshStatus() {
  const res = await apiGet("/switch/status");
  if (!res.ok) return;
  const status = await res.json();

  // Status badge
  const badge = document.getElementById("status-badge");
  const statusMap = {
    active: { label: "Active 🟢", cls: "badge-active" },
    warning_sent: { label: "Warning Sent ⚠️", cls: "badge-warning" },
    transfer_pending: { label: "Pending Transfer 🔴", cls: "badge-danger" },
    transferred: { label: "Transferred ✅", cls: "badge-info" },
  };
  const s = statusMap[status.status] || { label: status.status, cls: "" };
  badge.textContent = s.label;
  badge.className = `status-badge ${s.cls}`;

  // Last active
  document.getElementById("last-active").textContent = formatDate(status.last_active);
  document.getElementById("hours-inactive").textContent = `${status.hours_inactive.toFixed(1)}h inactive`;
  document.getElementById("next-action").textContent = status.next_action;
  document.getElementById("file-count-stat").textContent = status.file_count;

  // Trusted email
  const trustedDisplay = document.getElementById("trusted-display");
  const trustedInput = document.getElementById("trusted-email");
  if (status.trusted_email) {
    trustedDisplay.textContent = status.trusted_email;
    trustedInput.value = status.trusted_email;
  } else {
    trustedDisplay.textContent = "Not set";
    trustedInput.value = "";
  }

  // Progress bar
  const warningH = 48, transferH = 72;
  const pct = Math.min(100, (status.hours_inactive / transferH) * 100);
  document.getElementById("inactivity-bar").style.width = `${pct}%`;
  document.getElementById("inactivity-bar").className =
    `progress-fill ${pct >= 66 ? "danger" : pct >= 40 ? "warning" : ""}`;
}

// ── Files Panel ───────────────────────────────────────────────────────────────
async function refreshFiles() {
  try {
    currentFiles = await listFiles();
    renderFiles();
  } catch (err) {
    console.error("File list error:", err);
  }
}

function renderFiles() {
  const list = document.getElementById("files-list");
  const empty = document.getElementById("files-empty");

  if (currentFiles.length === 0) {
    list.innerHTML = "";
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");

  list.innerHTML = currentFiles.map((f) => `
    <div class="file-item" data-id="${f.id}">
      <div class="file-icon">${getFileIcon(f.mime_type)}</div>
      <div class="file-info">
        <div class="file-name">${escHtml(f.original_name_hint)}</div>
        <div class="file-meta">${formatBytes(f.file_size)} · ${formatDate(f.uploaded_at)}</div>
      </div>
      <div class="file-actions">
        <button class="btn-icon btn-download" data-id="${f.id}" title="Download & Decrypt">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/>
            <polyline points="7 10 12 15 17 10"/>
            <line x1="12" y1="15" x2="12" y2="3"/>
          </svg>
        </button>
        <button class="btn-icon btn-delete" data-id="${f.id}" title="Delete">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <polyline points="3 6 5 6 21 6"/>
            <path d="M19 6l-1 14H6L5 6"/>
            <path d="M10 11v6M14 11v6"/>
          </svg>
        </button>
      </div>
    </div>
  `).join("");

  // Bind events
  list.querySelectorAll(".btn-download").forEach((btn) => {
    btn.addEventListener("click", () => handleDownload(btn.dataset.id));
  });
  list.querySelectorAll(".btn-delete").forEach((btn) => {
    btn.addEventListener("click", () => handleDelete(btn.dataset.id));
  });
}

async function handleDownload(fileId) {
  if (!encKeyReady) { showPasswordModal(); return; }
  const file = currentFiles.find((f) => f.id === fileId);
  if (!file) return;
  try {
    showToast("Decrypting and downloading…", "info");
    await downloadAndDecrypt(fileId, file.original_name_hint, file.file_iv, file.mime_type);
  } catch (err) {
    showToast(`Download failed: ${err.message}`, "error");
  }
}

async function handleDelete(fileId) {
  if (!confirm("Delete this file? This cannot be undone.")) return;
  try {
    await deleteFile(fileId);
    showToast("File deleted", "success");
    await refreshFiles();
    await refreshStatus();
  } catch (err) {
    showToast(`Delete failed: ${err.message}`, "error");
  }
}

// ── Upload Zone ───────────────────────────────────────────────────────────────
function setupEventListeners() {
  // Upload drop zone
  const dropZone = document.getElementById("drop-zone");
  const fileInput = document.getElementById("file-input");

  dropZone?.addEventListener("click", () => fileInput.click());
  dropZone?.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("drag-over");
  });
  dropZone?.addEventListener("dragleave", () => dropZone.classList.remove("drag-over"));
  dropZone?.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("drag-over");
    handleFiles([...e.dataTransfer.files]);
  });
  fileInput?.addEventListener("change", () => handleFiles([...fileInput.files]));

  // Trusted contact
  document.getElementById("trusted-form")?.addEventListener("submit", handleTrustedSave);
  document.getElementById("remove-trusted")?.addEventListener("click", handleTrustedRemove);

  // Check-in button
  document.getElementById("btn-checkin")?.addEventListener("click", handleCheckin);

  // Manual trigger
  document.getElementById("btn-trigger")?.addEventListener("click", handleManualTrigger);

  // Logout
  document.getElementById("btn-logout")?.addEventListener("click", logout);

  // Password modal confirm
  document.getElementById("pwd-confirm-btn")?.addEventListener("click", handlePasswordConfirm);

  // Activity log toggle
  document.getElementById("btn-activity")?.addEventListener("click", toggleActivityLog);
}

async function handleFiles(files) {
  if (!encKeyReady) { showPasswordModal(); return; }
  if (!files.length) return;

  const progressSection = document.getElementById("upload-progress");
  progressSection.classList.remove("hidden");

  for (const file of files) {
    const bar = document.getElementById("upload-bar");
    const label = document.getElementById("upload-label");
    label.textContent = `Encrypting ${file.name}…`;
    bar.style.width = "0%";

    try {
      await uploadFile(file, (pct) => {
        bar.style.width = `${pct}%`;
        label.textContent = pct < 55
          ? `Encrypting ${file.name}… ${pct}%`
          : `Uploading ${file.name}… ${pct}%`;
      });
      showToast(`${file.name} uploaded`, "success");
    } catch (err) {
      showToast(`Upload failed: ${err.message}`, "error");
    }
  }

  progressSection.classList.add("hidden");
  document.getElementById("file-input").value = "";
  await refreshFiles();
  await refreshStatus();
}

// ── Trusted Contact ───────────────────────────────────────────────────────────
async function handleTrustedSave(e) {
  e.preventDefault();
  const email = document.getElementById("trusted-email").value.trim();
  if (!email) return;
  try {
    const res = await apiPut("/switch/trusted", { email });
    const data = await res.json();
    if (!res.ok) { showToast(data.detail || "Failed", "error"); return; }
    showToast("Trusted contact saved", "success");
    await refreshStatus();
  } catch { showToast("Network error", "error"); }
}

async function handleTrustedRemove() {
  if (!confirm("Remove trusted contact?")) return;
  try {
    await apiDelete("/switch/trusted");
    showToast("Trusted contact removed", "success");
    await refreshStatus();
  } catch { showToast("Failed", "error"); }
}

// ── Check-in ──────────────────────────────────────────────────────────────────
async function handleCheckin() {
  const btn = document.getElementById("btn-checkin");
  btn.disabled = true;
  try {
    const res = await apiPost("/switch/checkin", {});
    if (res.ok) {
      showToast("✅ Timer reset! You're alive.", "success");
      await refreshStatus();
    }
  } finally {
    btn.disabled = false;
  }
}

// ── Manual Trigger ────────────────────────────────────────────────────────────
async function handleManualTrigger() {
  if (!confirm("⚠️ This will immediately send your files to your trusted contact. Continue?")) return;
  try {
    const res = await apiPost("/switch/trigger", {});
    const data = await res.json();
    if (!res.ok) { showToast(data.detail || "Failed", "error"); return; }
    showToast("🚀 Transfer initiated to trusted contact!", "success");
    await refreshStatus();
  } catch { showToast("Network error", "error"); }
}

// ── Activity Log ──────────────────────────────────────────────────────────────
async function toggleActivityLog() {
  const panel = document.getElementById("activity-panel");
  if (!panel.classList.contains("hidden")) {
    panel.classList.add("hidden");
    return;
  }
  try {
    const res = await apiGet("/switch/activity");
    const data = await res.json();
    const list = document.getElementById("activity-list");
    list.innerHTML = (data.logs || []).map((log) => `
      <div class="activity-item">
        <span class="activity-event">${escHtml(log.event_type)}</span>
        <span class="activity-detail">${escHtml(log.detail || "")}</span>
        <span class="activity-time">${formatDate(log.timestamp)}</span>
      </div>
    `).join("") || "<p style='color:#64748b'>No activity yet</p>";
    panel.classList.remove("hidden");
  } catch { showToast("Failed to load activity", "error"); }
}

// ── Password Modal ────────────────────────────────────────────────────────────
function showPasswordModal() {
  document.getElementById("pwd-modal").classList.remove("hidden");
}

async function handlePasswordConfirm() {
  const pwd = document.getElementById("pwd-input").value;
  if (!pwd || !currentUser?.key_salt) return;
  try {
    await initEncryptionKey(pwd, currentUser.key_salt);
    encKeyReady = true;
    document.getElementById("pwd-modal").classList.add("hidden");
    document.getElementById("pwd-input").value = "";
    showToast("Encryption key ready", "success");
  } catch {
    showToast("Failed to initialize key", "error");
  }
}

// ── Auto-refresh ──────────────────────────────────────────────────────────────
function startAutoRefresh() {
  setInterval(async () => {
    await refreshStatus();
  }, 60_000); // refresh status every minute
}

// ── Logout ────────────────────────────────────────────────────────────────────
async function logout() {
  try { await apiPost("/auth/logout", {}); } catch {}
  clearTokens();
  sessionStorage.clear();
  window.location.href = "/index.html";
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function showLoading(show) {
  document.getElementById("loading-overlay")?.classList.toggle("hidden", !show);
}

function showToast(msg, type = "info") {
  const container = document.getElementById("toast-container");
  const toast = document.createElement("div");
  toast.className = `toast toast-${type}`;
  toast.textContent = msg;
  container.appendChild(toast);
  requestAnimationFrame(() => toast.classList.add("show"));
  setTimeout(() => {
    toast.classList.remove("show");
    setTimeout(() => toast.remove(), 300);
  }, 3500);
}

function escHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
