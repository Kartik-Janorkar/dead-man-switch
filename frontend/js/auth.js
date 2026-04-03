/**
 * auth.js — Login / Signup logic for index.html
 */
import { generateSalt, deriveKey } from "./crypto.js";
import { apiPost, setTokens, loadStoredTokens } from "./api.js";

// Redirect if already logged in
if (loadStoredTokens()) {
  window.location.href = "/dashboard.html";
}

// ── DOM refs ──────────────────────────────────────────────────────────────────
const loginForm = document.getElementById("login-form");
const signupForm = document.getElementById("signup-form");
const tabLogin = document.getElementById("tab-login");
const tabSignup = document.getElementById("tab-signup");
const loginError = document.getElementById("login-error");
const signupError = document.getElementById("signup-error");
const signupSuccess = document.getElementById("signup-success");

// ── Tab switching ─────────────────────────────────────────────────────────────
tabLogin?.addEventListener("click", () => showTab("login"));
tabSignup?.addEventListener("click", () => showTab("signup"));

function showTab(tab) {
  loginForm.classList.toggle("hidden", tab !== "login");
  signupForm.classList.toggle("hidden", tab !== "signup");
  tabLogin.classList.toggle("active", tab === "login");
  tabSignup.classList.toggle("active", tab === "signup");
  clearErrors();
}

function clearErrors() {
  [loginError, signupError, signupSuccess].forEach((el) => {
    if (el) { el.textContent = ""; el.className = "form-msg"; }
  });
}

function showError(el, msg) {
  el.textContent = msg;
  el.classList.add("error");
}

function showSuccess(el, msg) {
  el.textContent = msg;
  el.classList.add("success");
}

function setLoading(btn, loading) {
  btn.disabled = loading;
  btn.dataset.originalText = btn.dataset.originalText || btn.innerHTML;
  btn.innerHTML = loading
    ? `<span class="spinner"></span> Processing...`
    : btn.dataset.originalText;
}

// ── Signup ────────────────────────────────────────────────────────────────────
signupForm?.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearErrors();
  const btn = signupForm.querySelector("button[type=submit]");
  const email = document.getElementById("signup-email").value.trim();
  const password = document.getElementById("signup-password").value;
  const confirm = document.getElementById("signup-confirm").value;

  if (password !== confirm) {
    return showError(signupError, "Passwords do not match");
  }

  setLoading(btn, true);
  try {
    // Generate client-side salt for key derivation
    const salt = generateSalt();

    const res = await apiPost("/auth/signup", { email, password, key_salt: salt });
    const data = await res.json();

    if (!res.ok) {
      showError(signupError, data.detail || "Signup failed");
      return;
    }
    showSuccess(signupSuccess, "Account created! Please log in.");
    signupForm.reset();
    setTimeout(() => showTab("login"), 1500);
  } catch (err) {
    showError(signupError, "Network error. Is the backend running?");
  } finally {
    setLoading(btn, false);
  }
});

// ── Login ─────────────────────────────────────────────────────────────────────
loginForm?.addEventListener("submit", async (e) => {
  e.preventDefault();
  clearErrors();
  const btn = loginForm.querySelector("button[type=submit]");
  const email = document.getElementById("login-email").value.trim();
  const password = document.getElementById("login-password").value;

  setLoading(btn, true);
  try {
    const res = await apiPost("/auth/login", { email, password });
    const data = await res.json();

    if (res.status === 202) {
      // 2FA required
      showSuccess(loginError, "OTP sent to your email. Check your inbox.");
      // TODO: Show OTP input in a follow-up
      return;
    }

    if (!res.ok) {
      showError(loginError, data.detail || "Login failed");
      return;
    }

    // Store tokens and derived key salt (fetched on dashboard)
    setTokens(data.access_token, data.refresh_token);
    // Store password temporarily in session for key derivation (cleared after use)
    sessionStorage.setItem("dms_pwd_session", password);
    window.location.href = "/dashboard.html";
  } catch (err) {
    showError(loginError, "Network error. Is the backend running?");
  } finally {
    setLoading(btn, false);
  }
});
