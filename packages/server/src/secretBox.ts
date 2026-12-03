import type { Env } from "./env.js";

// AES-GCM encryption at rest for operational private keys, using the
// deployment's own KEY_ENCRYPTION_KEY secret. Same approach zz's own worker
// already uses for OAuth tokens -- not invented fresh here, just self-
// contained since this is a separate repo with no code to share from zz.

function toBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function toBase64(bytes: Uint8Array | ArrayBuffer): string {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (const b of arr) bin += String.fromCharCode(b);
  return btoa(bin);
}

async function importAesKey(keyB64: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", toBytes(keyB64) as BufferSource, "AES-GCM", false, ["encrypt", "decrypt"]);
}

/** Returns `<base64 iv>.<base64 ciphertext>`. */
export async function encryptSecret(plaintext: string, keyB64: string): Promise<string> {
  const key = await importAesKey(keyB64);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plaintext));
  return `${toBase64(iv)}.${toBase64(ciphertext)}`;
}

/** One-way hash for login secrets -- checked, never decrypted back. */
export async function hashSecret(plaintext: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(plaintext));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function randomSecret(): string {
  return toBase64(crypto.getRandomValues(new Uint8Array(32))).replace(/[+/=]/g, "");
}

// A human-chosen password needs key stretching: it doesn't start with 256
// bits of entropy, so a single unsalted SHA-256 (hashSecret) could be
// brute-forced after a database leak. PBKDF2-HMAC-SHA256 with a random
// 16-byte salt per password, using Web Crypto's deriveBits.
//
// Stored as `pbkdf2$<iterations>$<salt b64>$<hash b64>`. Each hash records
// its own iteration count, so changing PBKDF2_ITERATIONS never breaks an
// existing password; the new count applies to passwords set afterwards.
//
// The default is 100,000 so the registrar runs on the Workers Free plan,
// which allows 10 ms of CPU per request: 300,000 iterations (about 29 ms)
// failed there. OWASP recommends 600,000 for PBKDF2-HMAC-SHA256; an
// operator on a paid plan should set PBKDF2_ITERATIONS to that.
export const DEFAULT_PBKDF2_ITERATIONS = 100_000;

/** The iteration count for new password hashes: PBKDF2_ITERATIONS if set, else the default. Never below the default. */
export function pbkdf2Iterations(env: Pick<Env, "PBKDF2_ITERATIONS">): number {
  const raw = env.PBKDF2_ITERATIONS?.trim();
  if (!raw) return DEFAULT_PBKDF2_ITERATIONS;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < DEFAULT_PBKDF2_ITERATIONS) {
    throw new Error(`PBKDF2_ITERATIONS must be a whole number of at least ${DEFAULT_PBKDF2_ITERATIONS}; got "${raw}"`);
  }
  return n;
}

export async function hashPassword(env: Pick<Env, "PBKDF2_ITERATIONS">, password: string): Promise<string> {
  const iterations = pbkdf2Iterations(env);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: salt as BufferSource, iterations }, key, 256);
  return `pbkdf2$${iterations}$${toBase64(salt)}$${toBase64(bits)}`;
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** Verifies a login secret against a stored hash: a PBKDF2 hash at its recorded iteration count, or a bare SHA-256 hex digest. */
export async function verifyCredential(plaintext: string, stored: string): Promise<boolean> {
  if (stored.startsWith("pbkdf2$")) {
    const parts = stored.split("$");
    if (parts.length !== 4) return false;
    const [, iterStr, saltB64, hashB64] = parts;
    const iterations = Number(iterStr);
    if (!Number.isInteger(iterations) || iterations <= 0) return false;
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(plaintext), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: toBytes(saltB64) as BufferSource, iterations }, key, 256);
    return constantTimeEqual(toBase64(bits), hashB64);
  }
  return constantTimeEqual(await hashSecret(plaintext), stored);
}

export async function decryptSecret(encoded: string, keyB64: string): Promise<string> {
  const [ivB64, ctB64] = encoded.split(".");
  const key = await importAesKey(keyB64);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toBytes(ivB64) as BufferSource },
    key,
    toBytes(ctB64) as BufferSource,
  );
  return new TextDecoder().decode(plaintext);
}
