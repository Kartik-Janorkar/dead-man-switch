/**
 * crypto.js — Client-side AES-256-GCM encryption using Web Crypto API
 *
 * ZERO-KNOWLEDGE DESIGN:
 *   - Encryption key derived from user password via PBKDF2-SHA256
 *   - All encryption/decryption happens in the browser
 *   - Server NEVER receives plaintext files or raw keys
 */

const PBKDF2_ITERATIONS = 100_000;
const KEY_LENGTH = 256;

// ── Utilities ─────────────────────────────────────────────────────────────────

function buf2hex(buffer) {
  return [...new Uint8Array(buffer)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hex2buf(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes.buffer;
}

function buf2b64(buffer) {
  return btoa(String.fromCharCode(...new Uint8Array(buffer)));
}

function b642buf(b64) {
  const bin = atob(b64);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}

// ── Salt Generation ───────────────────────────────────────────────────────────

/**
 * Generate a random 32-byte salt (hex).
 * Call once at signup; store salt in DB for key re-derivation.
 */
export function generateSalt() {
  const salt = crypto.getRandomValues(new Uint8Array(32));
  return buf2hex(salt.buffer);
}

// ── Key Derivation ────────────────────────────────────────────────────────────

/**
 * Derive AES-256-GCM key from password + salt using PBKDF2.
 * @param {string} password - User's plaintext password
 * @param {string} saltHex  - Hex-encoded salt string
 * @returns {Promise<CryptoKey>}
 */
export async function deriveKey(password, saltHex) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: hex2buf(saltHex),
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: KEY_LENGTH },
    false,
    ["encrypt", "decrypt"]
  );
}

// ── File Encryption ───────────────────────────────────────────────────────────

/**
 * Encrypt a File or ArrayBuffer with AES-256-GCM.
 * @param {File|ArrayBuffer} fileOrBuffer
 * @param {CryptoKey} key
 * @returns {Promise<{ ciphertext: ArrayBuffer, ivB64: string }>}
 */
export async function encryptFile(fileOrBuffer, key) {
  const plaintext =
    fileOrBuffer instanceof ArrayBuffer
      ? fileOrBuffer
      : await fileOrBuffer.arrayBuffer();

  const iv = crypto.getRandomValues(new Uint8Array(12)); // 96-bit IV for AES-GCM
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    plaintext
  );

  return { ciphertext, ivB64: buf2b64(iv.buffer) };
}

/**
 * Encrypt a filename string.
 * @param {string} filename
 * @param {CryptoKey} key
 * @returns {Promise<{ ciphertextB64: string, ivB64: string }>}
 */
export async function encryptFilename(filename, key) {
  const enc = new TextEncoder();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    enc.encode(filename)
  );
  return { ciphertextB64: buf2b64(ciphertext), ivB64: buf2b64(iv.buffer) };
}

// ── File Decryption ───────────────────────────────────────────────────────────

/**
 * Decrypt an encrypted file blob.
 * @param {ArrayBuffer} ciphertext
 * @param {CryptoKey} key
 * @param {string} ivB64 - base64-encoded IV
 * @returns {Promise<ArrayBuffer>}
 */
export async function decryptFile(ciphertext, key, ivB64) {
  const iv = b642buf(ivB64);
  return crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
}

/**
 * Decrypt an encrypted filename.
 * @param {string} ciphertextB64
 * @param {CryptoKey} key
 * @param {string} ivB64
 * @returns {Promise<string>}
 */
export async function decryptFilename(ciphertextB64, key, ivB64) {
  const plain = await decryptFile(b642buf(ciphertextB64), key, ivB64);
  return new TextDecoder().decode(plain);
}

// ── Download Helper ───────────────────────────────────────────────────────────

/**
 * Trigger browser download of a decrypted buffer.
 * @param {ArrayBuffer} buffer
 * @param {string} filename
 * @param {string} mimeType
 */
export function triggerDownload(buffer, filename, mimeType = "application/octet-stream") {
  const blob = new Blob([buffer], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }, 100);
}
