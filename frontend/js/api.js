/**
 * api.js — Authenticated fetch wrapper
 * Handles token refresh transparently on 401 responses.
 */

const API_BASE = window.location.origin;

let _accessToken = null;
let _refreshToken = null;

export function setTokens(access, refresh) {
  _accessToken = access;
  _refreshToken = refresh;
  if (access) sessionStorage.setItem("dms_access", access);
  if (refresh) localStorage.setItem("dms_refresh", refresh);
}

export function loadStoredTokens() {
  _accessToken = sessionStorage.getItem("dms_access");
  _refreshToken = localStorage.getItem("dms_refresh");
  return !!_accessToken;
}

export function clearTokens() {
  _accessToken = null;
  _refreshToken = null;
  sessionStorage.removeItem("dms_access");
  localStorage.removeItem("dms_refresh");
}

export function getAccessToken() {
  return _accessToken;
}

async function _refreshAccessToken() {
  if (!_refreshToken) return false;
  try {
    const res = await fetch(`${API_BASE}/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: _refreshToken }),
    });
    if (!res.ok) {
      clearTokens();
      return false;
    }
    const data = await res.json();
    setTokens(data.access_token, data.refresh_token);
    return true;
  } catch {
    return false;
  }
}

/**
 * Authenticated fetch — auto-refreshes token on 401.
 */
export async function apiFetch(path, options = {}) {
  const headers = {
    ...(options.headers || {}),
  };

  // Don't set Content-Type for FormData (browser sets multipart boundary)
  if (!(options.body instanceof FormData)) {
    headers["Content-Type"] = headers["Content-Type"] || "application/json";
  }

  if (_accessToken) {
    headers["Authorization"] = `Bearer ${_accessToken}`;
  }

  let res = await fetch(`${API_BASE}${path}`, { ...options, headers });

  // Attempt token refresh on 401
  if (res.status === 401 && _refreshToken) {
    const refreshed = await _refreshAccessToken();
    if (refreshed) {
      headers["Authorization"] = `Bearer ${_accessToken}`;
      res = await fetch(`${API_BASE}${path}`, { ...options, headers });
    }
  }

  return res;
}

/**
 * Convenience helpers
 */
export async function apiGet(path) {
  return apiFetch(path, { method: "GET" });
}

export async function apiPost(path, body) {
  return apiFetch(path, {
    method: "POST",
    body: body instanceof FormData ? body : JSON.stringify(body),
  });
}

export async function apiDelete(path) {
  return apiFetch(path, { method: "DELETE" });
}

export async function apiPut(path, body) {
  return apiFetch(path, {
    method: "PUT",
    body: JSON.stringify(body),
  });
}
