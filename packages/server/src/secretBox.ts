import type { Env } from "./env.js";

// AES-256-GCM encryption at rest for private keys, under the deployment's
// KEY_ENCRYPTION_KEY secret (32 random bytes).
//
// Format: `v1.<key id>.<base64 iv>.<base64 ciphertext>`.
// - The key id is the first 8 bytes of SHA-256 of the encryption key, in
//   hex. It names the key a value was encrypted with, so a value encrypted
//   under a different key fails with a clear error, and a later version can
//   support more than one key (rotation) without changing stored data.
// - The IV is 12 random bytes, new for every encryption.
// - Every value is bound to a context (GCM additional authenticated data):
//   the row it belongs to and its public key. A ciphertext copied into
//   another row, or next to another public key, fails to decrypt.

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
  const raw = toBytes(keyB64);
  if (raw.length !== 32) throw new Error("KEY_ENCRYPTION_KEY must be 32 bytes, base64-encoded");
  return crypto.subtle.importKey("raw", raw as BufferSource, "AES-GCM", false, ["encrypt", "decrypt"]);
}

/** The key id of an encryption key: the first 8 bytes of its SHA-256 digest, in hex. */
export async function encryptionKeyId(keyB64: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", toBytes(keyB64) as BufferSource));
  return Array.from(digest.slice(0, 8), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** The context of a key the registrar holds for an identity (held_keys, pending_recovery_keys). */
export function heldKeyContext(did: string, publicKey: string): string {
  return `did:guardian held key\n${did}\n${publicKey}`;
}

/** The context of one of the registrar's OIDC signing keys. */
export function oidcKeyContext(alg: string, publicKey: string): string {
  return `did:guardian oidc signing key\n${alg}\n${publicKey}`;
}

/** Encrypts `plaintext`, bound to `context`. Returns `v1.<key id>.<iv>.<ciphertext>`. */
export async function encryptSecret(plaintext: string, keyB64: string, context: string): Promise<string> {
  const key = await importAesKey(keyB64);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const additionalData = new TextEncoder().encode(context);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, new TextEncoder().encode(plaintext));
  return `v1.${await encryptionKeyId(keyB64)}.${toBase64(iv)}.${toBase64(ciphertext)}`;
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

/** Whether a stored login secret hash is weaker than what hashPassword now produces: a bare SHA-256 digest, or PBKDF2 with fewer iterations than PBKDF2_ITERATIONS. */
export function needsRehash(env: Pick<Env, "PBKDF2_ITERATIONS">, stored: string): boolean {
  if (!stored.startsWith("pbkdf2$")) return true;
  return Number(stored.split("$")[1]) < pbkdf2Iterations(env);
}

export function constantTimeEqual(a: string, b: string): boolean {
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

/** Decrypts a value from encryptSecret. Throws if it was encrypted under another key or for another context. */
export async function decryptSecret(encoded: string, keyB64: string, context: string): Promise<string> {
  const parts = encoded.split(".");
  if (parts.length !== 4 || parts[0] !== "v1") throw new Error("unrecognized encrypted value format");
  const [, keyId, ivB64, ctB64] = parts;
  const currentId = await encryptionKeyId(keyB64);
  if (keyId !== currentId) throw new Error(`this value was encrypted under key ${keyId}, but KEY_ENCRYPTION_KEY is key ${currentId}`);
  const key = await importAesKey(keyB64);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toBytes(ivB64) as BufferSource, additionalData: new TextEncoder().encode(context) },
    key,
    toBytes(ctB64) as BufferSource,
  );
  return new TextDecoder().decode(plaintext);
}
