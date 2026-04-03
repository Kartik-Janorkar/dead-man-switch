/**
 * files.js — File upload, list, and delete for the dashboard.
 * All encryption/decryption is client-side via crypto.js.
 */

import { deriveKey, encryptFile, encryptFilename, decryptFile, decryptFilename, triggerDownload } from "./crypto.js";
import { apiFetch, apiDelete, getAccessToken } from "./api.js";

const API_BASE = window.location.origin;

// Cached derived key (set after login)
let _key = null;
let _salt = null;

/**
 * Initialize encryption key from password + salt.
 * Called once on dashboard load.
 */
export async function initEncryptionKey(password, saltHex) {
  _salt = saltHex;
  _key = await deriveKey(password, saltHex);
  console.log("[crypto] Encryption key derived");
}

export function isKeyReady() {
  return _key !== null;
}

// ── Upload ────────────────────────────────────────────────────────────────────

/**
 * Encrypt and upload a single File.
 * @param {File} file
 * @param {function} onProgress - callback(percent: number)
 */
export async function uploadFile(file, onProgress) {
  if (!_key) throw new Error("Encryption key not initialized");

  onProgress?.(5);

  // 1. Encrypt file content
  const { ciphertext, ivB64 } = await encryptFile(file, _key);
  onProgress?.(40);

  // 2. Encrypt filename
  const { ciphertextB64: fnCipherB64, ivB64: fnIvB64 } = await encryptFilename(file.name, _key);
  // Pack both IV values: file IV + filename IV separated by ":"
  // We'll store filename IV alongside filename_encrypted as a combined string
  const filenameEncryptedPacked = `${fnIvB64}::${fnCipherB64}`;
  onProgress?.(50);

  // 3. Build FormData with encrypted blob + metadata
  const formData = new FormData();
  formData.append("file", new Blob([ciphertext], { type: "application/octet-stream" }), "encrypted.bin");
  formData.append("filename_encrypted", filenameEncryptedPacked);
  formData.append("original_name_hint", file.name);  // plain hint shown in UI
  formData.append("file_iv", ivB64);
  formData.append("key_salt", _salt);
  formData.append("mime_type", file.type || "application/octet-stream");

  onProgress?.(55);

  // 4. Upload via XHR for real progress tracking
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", `${API_BASE}/files/upload`);
    xhr.setRequestHeader("Authorization", `Bearer ${getAccessToken()}`);

    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) {
        const pct = 55 + Math.round((e.loaded / e.total) * 40);
        onProgress?.(pct);
      }
    };

    xhr.onload = () => {
      if (xhr.status === 201) {
        onProgress?.(100);
        resolve(JSON.parse(xhr.responseText));
      } else {
        reject(new Error(JSON.parse(xhr.responseText)?.detail || "Upload failed"));
      }
    };
    xhr.onerror = () => reject(new Error("Network error during upload"));
    xhr.send(formData);
  });
}

// ── List Files ────────────────────────────────────────────────────────────────

export async function listFiles() {
  const res = await apiFetch("/files/list");
  if (!res.ok) throw new Error("Failed to fetch files");
  const data = await res.json();
  return data.files || [];
}

// ── Download & Decrypt ────────────────────────────────────────────────────────

export async function downloadAndDecrypt(fileId, originalNameHint, fileIvB64, mimeType) {
  if (!_key) throw new Error("Encryption key not initialized");

  const res = await apiFetch(`/files/download/${fileId}`);
  if (!res.ok) throw new Error("Failed to download file");

  const ciphertext = await res.arrayBuffer();
  const plaintext = await decryptFile(ciphertext, _key, fileIvB64);
  triggerDownload(plaintext, originalNameHint, mimeType);
}

// ── Delete ────────────────────────────────────────────────────────────────────

export async function deleteFile(fileId) {
  const res = await apiDelete(`/files/${fileId}`);
  if (!res.ok) {
    const data = await res.json();
    throw new Error(data.detail || "Delete failed");
  }
  return true;
}

// ── Format helpers ────────────────────────────────────────────────────────────

export function formatBytes(bytes) {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${(bytes / Math.pow(k, i)).toFixed(1)} ${sizes[i]}`;
}

export function formatDate(isoString) {
  return new Date(isoString).toLocaleString(undefined, {
    year: "numeric", month: "short", day: "numeric",
    hour: "2-digit", minute: "2-digit"
  });
}

export function getFileIcon(mimeType) {
  if (!mimeType) return "📄";
  if (mimeType.startsWith("image/")) return "🖼️";
  if (mimeType.startsWith("video/")) return "🎬";
  if (mimeType.startsWith("audio/")) return "🎵";
  if (mimeType.includes("pdf")) return "📕";
  if (mimeType.includes("zip") || mimeType.includes("compressed")) return "📦";
  if (mimeType.includes("text")) return "📝";
  if (mimeType.includes("spreadsheet") || mimeType.includes("excel")) return "📊";
  if (mimeType.includes("presentation") || mimeType.includes("powerpoint")) return "📊";
  return "📄";
}
