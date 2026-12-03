// Canonical JSON, hashes, Multikey keys and ML-DSA-44 signatures. Portable
// across Node.js, browsers and Cloudflare Workers: Web Crypto where the
// runtime has it, @noble/post-quantum where it doesn't.

/**
 * RFC 8785 (JSON Canonicalization Scheme): sorted object keys (by UTF-16
 * code unit -- exactly what JS's `<`/`>` string comparison already does,
 * so no special-cased comparator is needed), `JSON.stringify` otherwise
 * for every leaf value. `assertJCSSafe` (below) rules out the input
 * shapes where JCS's own number-serialization rules would otherwise
 * matter (this method never needs a float in signed content, so the
 * simplest fix is to forbid one outright rather than implement ECMA-262
 * `Number::toString` faithfully).
 *
 * WS-3.1 (audit): emits the sorted entries directly into the output
 * string, rather than building a sorted plain object and handing THAT to
 * `JSON.stringify` (a previous version of this function did exactly
 * that). ECMAScript's own OwnPropertyKeys ordering enumerates
 * integer-like string keys ("0", "1", ..., "2", "10") in ascending
 * NUMERIC order before any other string key, unconditionally -- a plain
 * object can never be MADE to iterate (and therefore stringify) in a
 * different order no matter what order its properties were inserted in,
 * which silently discarded this function's own `.sort()` for any object
 * with such a key (e.g. a `services` map with keys like "2" and "10")
 * and fell back to JS's own numeric-first order instead of RFC 8785's
 * required lexicographic one -- exactly the kind of divergence that
 * makes two conformant JCS implementations disagree on the SAME input's
 * canonical form, and therefore on its cid.
 */
/**
 * WS-3.1 (audit): `canonicalize` now checks JCS-safety itself, once, on
 * the full input, before producing any output -- previously every
 * caller had to remember to call `assertJCSSafe` separately first (both
 * current call sites, createProof/verifyProof in operations.ts, did,
 * but nothing enforced that a future one would), and the one case that
 * actually mattered -- `verifyProof` canonicalizing a wire-supplied
 * proof's own proofConfig, fully attacker-controlled content -- only
 * ever ran assertJCSSafe against unsecuredDoc, never against
 * proofConfig itself. WS-1.9's validateProofShape closes that one
 * specific gap already (created is checked against a strict regex,
 * every other field against an exact expected value), but a function
 * this foundational shouldn't depend on every caller, present and
 * future, remembering to pre-check its input correctly.
 */
export function canonicalize(value: unknown): string {
  assertJCSSafe(value);
  return canonicalizeUnchecked(value);
}

function canonicalizeUnchecked(value: unknown): string {
  if (value === null || typeof value === "number" || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => (v === undefined ? "null" : canonicalizeUnchecked(v))).join(",")}]`;
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((k) => record[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeUnchecked(record[k])}`);
    return `{${parts.join(",")}}`;
  }
  return JSON.stringify(value); // undefined at the top level, matching JSON.stringify's own behavior there
}

const LONE_SURROGATE_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?:^|[^\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/**
 * Rejects the input shapes that would otherwise make RFC 8785's own
 * number-serialization rules (ECMA-262 `Number::toString`) and lone
 * surrogates in strings matter for interop: no non-integer number, no
 * number outside JS's own safe-integer range (a round-trip through a
 * non-JS implementation could lose precision), and no unpaired UTF-16
 * surrogate (undefined behavior once re-encoded as UTF-8). `-0` is
 * NOT one of these -- JSON.stringify(-0) already produces "0" in JS,
 * matching RFC 8785's own canonical form exactly, so it round-trips
 * identically to 0 with no divergence risk. None of this method's own
 * operation content ever legitimately needs a non-integer or
 * out-of-range number, so forbidding those outright is simpler than
 * matching every other implementation's number formatting exactly.
 */
export function assertJCSSafe(value: unknown): void {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("JCS: number must be finite");
    if (!Number.isInteger(value)) throw new Error("JCS: floating-point numbers are not allowed");
    // F-4 (audit, corrected per thoward-59's review): -0 is not
    // actually unsafe here -- REQ-5-2 is value-based (the value of -0
    // IS the integer 0, same as a Python `json` parse of "-0" can't
    // even see the sign), and canonicalizeUnchecked's own
    // JSON.stringify(-0) already produces "0" in JS (verified: it does
    // NOT produce "-0", contrary to this function's own former
    // comment) -- exactly RFC 8785's own canonical form. -0 was never
    // actually rejected here for a real cross-implementation
    // divergence; it's accepted and canonicalizes identically to 0.
    if (!Number.isSafeInteger(value)) throw new Error("JCS: integer exceeds the safe range");
    return;
  }
  if (typeof value === "string") {
    if (LONE_SURROGATE_RE.test(value)) throw new Error("JCS: lone surrogate in string");
    return;
  }
  if (Array.isArray(value)) {
    for (const v of value) assertJCSSafe(v);
    return;
  }
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      // WS-3.1 (audit): a lone surrogate in a KEY is checked too, not
      // just in values -- RFC 8785 canonicalizes a key string with the
      // exact same escaping rules as any other string, so a key is
      // exactly as capable of carrying one.
      if (LONE_SURROGATE_RE.test(k)) throw new Error("JCS: lone surrogate in object key");
      assertJCSSafe(v);
    }
  }
}

function bytesToBase64url(bytes: ArrayBuffer | Uint8Array): string {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (const b of arr) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64urlToBytes(b64url: string): Uint8Array {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function sha256(input: string): Promise<ArrayBuffer> {
  return crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
}

/**
 * REQ-6-4: a sha2-256 multihash (multiformats, code 0x12, length 0x20),
 * base58btc-encoded with the multibase 'z' prefix -- the same encoding
 * `did:webvh` uses for `entryHash`. `value` must already have every
 * proof stripped (operations.ts's `unsecuredDocument`) -- ML-DSA
 * signing is randomized, so hashing a signature in would make the result
 * depend on which valid signature happened to be produced, not just on
 * content.
 */
export async function contentRef(value: unknown): Promise<string> {
  assertJCSSafe(value);
  const digest = new Uint8Array(await sha256(canonicalize(value)));
  return multihashEncode(digest);
}


const BASE58BTC_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/** Multibase ('z'-prefixed base58btc) encoding of a raw byte string -- used for both Multikey values and Data Integrity `proofValue`s, the two places this method's wire format uses multibase. */
export function toMultibaseBase58btc(bytes: Uint8Array): string {
  return "z" + base58btcEncode(bytes);
}

export function fromMultibaseBase58btc(s: string): Uint8Array {
  if (!s.startsWith("z")) throw new Error("expected a 'z'-prefixed (base58btc) multibase string");
  return base58btcDecode(s.slice(1));
}

const SHA2_256_MULTIHASH_CODE = 0x12; // single-byte varint
const SHA256_DIGEST_LENGTH = 0x20; // single-byte varint

/** sha2-256 multihash (multiformats): code || length || digest, multibase-encoded. See contentRef's own comment for why this, not a bare hash, is this method's anchor/entryHash format. */
function multihashEncode(digest: Uint8Array): string {
  const payload = new Uint8Array(2 + digest.length);
  payload[0] = SHA2_256_MULTIHASH_CODE;
  payload[1] = SHA256_DIGEST_LENGTH;
  payload.set(digest, 2);
  return toMultibaseBase58btc(payload);
}

function base58btcEncode(bytes: Uint8Array): string {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let s = "";
  while (n > 0n) {
    const r = Number(n % 58n);
    n /= 58n;
    s = BASE58BTC_ALPHABET[r] + s;
  }
  let leadingZeros = 0;
  for (const b of bytes) {
    if (b !== 0) break;
    leadingZeros++;
  }
  return BASE58BTC_ALPHABET[0].repeat(leadingZeros) + s;
}


function base58btcDecode(s: string): Uint8Array {
  let n = 0n;
  for (const char of s) {
    const idx = BASE58BTC_ALPHABET.indexOf(char);
    if (idx === -1) throw new Error(`invalid base58btc character: ${char}`);
    n = n * 58n + BigInt(idx);
  }
  const bytes: number[] = [];
  while (n > 0n) {
    bytes.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  let leadingZeros = 0;
  for (const char of s) {
    if (char !== BASE58BTC_ALPHABET[0]) break;
    leadingZeros++;
  }
  return new Uint8Array([...new Array(leadingZeros).fill(0), ...bytes]);
}



// ---------------------------------------------------------------------------
// Keys and signatures: ML-DSA-44 (FIPS 204), Section 5.3 and 5.4.
//
// Signing and verification use the runtime's own Web Crypto implementation
// of ML-DSA-44 where it exists (Node.js 24.7 or later, Cloudflare Workers
// with the `webcrypto_modern_algorithms` compatibility flag, recent
// Chromium), and fall back to @noble/post-quantum, a pure-JavaScript
// implementation, where it doesn't. Both produce and accept identical keys
// and signatures; the tests check that they interoperate.
// ---------------------------------------------------------------------------

/** One row of the spec's Table 1 (Section 5.3). */
export interface KeyType {
  name: string;
  multibasePrefix: string;
  multicodec: number;
  header: readonly number[];
  keyLength: number;
  cryptosuite: string;
  signatureLength: number;
}

/** Table 1: the key types this library implements. */
export const ML_DSA_44: KeyType = {
  name: "ML-DSA-44",
  multibasePrefix: "u",
  multicodec: 0x1210,
  header: [0x90, 0x24],
  keyLength: 1312,
  cryptosuite: "mldsa44-jcs-2024",
  signatureLength: 2420,
};
export const KEY_TYPES: readonly KeyType[] = [ML_DSA_44];

export interface Keypair {
  publicKey: string; // Multikey (REQ-5-8), the format a key has everywhere it appears
  privateKey: string; // base64url of the 32-byte ML-DSA-44 seed (FIPS 204 ML-DSA.KeyGen_internal input; the RFC 9964 "priv" format)
}

const SEED_LENGTH = 32;
const BASE64URL_RE = /^[A-Za-z0-9_-]*$/;

/** Multibase base64url without padding (prefix `u`). */
export function toMultibaseBase64url(bytes: Uint8Array): string {
  return "u" + bytesToBase64url(bytes);
}

/**
 * Decodes a `u` multibase string, accepting only the canonical encoding
 * (REQ-5-8, REQ-5-13): no padding, no characters outside the base64url
 * alphabet, and no nonzero trailing bits, so that each byte string has
 * exactly one encoding. Throws on anything else.
 */
export function fromMultibaseBase64url(s: string): Uint8Array {
  if (!s.startsWith("u")) throw new Error("expected a 'u'-prefixed (base64url) multibase string");
  const body = s.slice(1);
  if (!BASE64URL_RE.test(body) || body.length % 4 === 1) throw new Error("invalid base64url");
  const bytes = base64urlToBytes(body);
  if (bytesToBase64url(bytes) !== body) throw new Error("non-canonical base64url encoding");
  return bytes;
}

/** Reads an unsigned varint; returns undefined if it is truncated or longer than 4 bytes. */
function readVarint(bytes: Uint8Array): { value: number; length: number } | undefined {
  let value = 0;
  for (let i = 0; i < 4 && i < bytes.length; i++) {
    value += (bytes[i] & 0x7f) * 2 ** (7 * i);
    if (!(bytes[i] & 0x80)) return { value, length: i + 1 };
  }
  return undefined;
}

export type KeyClass =
  | { status: "valid"; type: KeyType; publicKey: Uint8Array }
  | { status: "unknown" } // a key type this library doesn't implement: REQ-8-1 "unsupported"
  | { status: "invalid"; reason: string };

/**
 * REQ-5-8/REQ-5-9: classifies a key. The key type is given by the
 * multibase prefix and the multicodec code. A prefix or code that is not
 * in Table 1 is an unknown key type (unsupported, REQ-8-1); a known type
 * whose encoding or length is wrong is invalid.
 */
export function classifyKey(key: unknown): KeyClass {
  if (typeof key !== "string" || key.length === 0) return { status: "invalid", reason: "REQ-5-8: a key must be a non-empty string" };
  const candidates = KEY_TYPES.filter((t) => key.startsWith(t.multibasePrefix));
  if (candidates.length === 0) return { status: "unknown" };
  let bytes: Uint8Array;
  try {
    bytes = fromMultibaseBase64url(key);
  } catch (e) {
    return { status: "invalid", reason: `REQ-5-8: ${(e as Error).message}` };
  }
  const varint = readVarint(bytes);
  if (!varint) return { status: "invalid", reason: "REQ-5-8: missing multicodec header" };
  const type = candidates.find((t) => t.multicodec === varint.value);
  if (!type) return { status: "unknown" };
  if (varint.length !== type.header.length || type.header.some((b, i) => bytes[i] !== b)) {
    return { status: "invalid", reason: `REQ-5-8: the header bytes of a ${type.name} key must be ${type.header.map((b) => b.toString(16)).join(" ")}` };
  }
  const publicKey = bytes.slice(type.header.length);
  if (publicKey.length !== type.keyLength) {
    return { status: "invalid", reason: `REQ-5-9: a ${type.name} public key must be ${type.keyLength} bytes, got ${publicKey.length}` };
  }
  return { status: "valid", type, publicKey };
}

function encodeMultikey(type: KeyType, publicKey: Uint8Array): string {
  const payload = new Uint8Array(type.header.length + publicKey.length);
  payload.set(type.header, 0);
  payload.set(publicKey, type.header.length);
  return toMultibaseBase64url(payload);
}

// --- ML-DSA-44 backends ----------------------------------------------------

interface MlDsaBackend {
  name: "webcrypto" | "noble";
  publicKeyFromSeed(seed: Uint8Array): Promise<Uint8Array>;
  sign(seed: Uint8Array, message: Uint8Array): Promise<Uint8Array>;
  verify(publicKey: Uint8Array, signature: Uint8Array, message: Uint8Array): Promise<boolean>;
}

// The ML-DSA members of Web Crypto (WICG "Modern Algorithms in the Web
// Cryptography API") are not yet in TypeScript's DOM types.
const subtle = crypto.subtle as unknown as {
  importKey(format: string, data: BufferSource, algorithm: { name: string }, extractable: boolean, usages: string[]): Promise<CryptoKey>;
  exportKey(format: string, key: CryptoKey): Promise<ArrayBuffer | JsonWebKey>;
  getPublicKey?(key: CryptoKey, usages: string[]): Promise<CryptoKey>;
  sign(algorithm: { name: string; context?: BufferSource }, key: CryptoKey, data: BufferSource): Promise<ArrayBuffer>;
  verify(algorithm: { name: string; context?: BufferSource }, key: CryptoKey, signature: BufferSource, data: BufferSource): Promise<boolean>;
};
const ALG = { name: "ML-DSA-44" };

const webCryptoBackend: MlDsaBackend = {
  name: "webcrypto",
  async publicKeyFromSeed(seed) {
    const priv = await subtle.importKey("raw-seed", seed as BufferSource, ALG, true, ["sign"]);
    if (subtle.getPublicKey) {
      const pub = await subtle.getPublicKey(priv, ["verify"]);
      return new Uint8Array((await subtle.exportKey("raw-public", pub)) as ArrayBuffer);
    }
    const jwk = (await subtle.exportKey("jwk", priv)) as JsonWebKey & { pub?: string };
    if (!jwk.pub) throw new Error("ML-DSA-44: the runtime exported no public key");
    return base64urlToBytes(jwk.pub);
  },
  async sign(seed, message) {
    const priv = await subtle.importKey("raw-seed", seed as BufferSource, ALG, false, ["sign"]);
    return new Uint8Array(await subtle.sign(ALG, priv, message as BufferSource));
  },
  async verify(publicKey, signature, message) {
    const pub = await subtle.importKey("raw-public", publicKey as BufferSource, ALG, false, ["verify"]);
    return subtle.verify(ALG, pub, signature as BufferSource, message as BufferSource);
  },
};

async function nobleBackend(): Promise<MlDsaBackend> {
  const { ml_dsa44 } = await import("@noble/post-quantum/ml-dsa.js");
  return {
    name: "noble",
    async publicKeyFromSeed(seed) {
      return ml_dsa44.keygen(seed).publicKey;
    },
    async sign(seed, message) {
      return ml_dsa44.sign(message, ml_dsa44.keygen(seed).secretKey);
    },
    async verify(publicKey, signature, message) {
      return ml_dsa44.verify(signature, message, publicKey);
    },
  };
}

let backendPromise: Promise<MlDsaBackend> | undefined;

/** The ML-DSA-44 implementation in use: the runtime's Web Crypto if it supports ML-DSA-44, else @noble/post-quantum. Chosen once, on first use. */
export function mlDsaBackend(): Promise<MlDsaBackend> {
  backendPromise ??= (async () => {
    try {
      await subtle.importKey("raw-seed", new Uint8Array(SEED_LENGTH), ALG, false, ["sign"]);
      return webCryptoBackend;
    } catch {
      return nobleBackend();
    }
  })();
  return backendPromise;
}

/** For tests: forces a backend, or restores automatic choice with undefined. */
export async function useMlDsaBackend(name: "webcrypto" | "noble" | undefined): Promise<void> {
  backendPromise = name === undefined ? undefined : Promise.resolve(name === "webcrypto" ? webCryptoBackend : await nobleBackend());
}

function seedOf(privateKeyB64url: string): Uint8Array {
  const seed = base64urlToBytes(privateKeyB64url);
  if (seed.length !== SEED_LENGTH) throw new Error(`an ML-DSA-44 private key is a ${SEED_LENGTH}-byte seed`);
  return seed;
}

/** A new ML-DSA-44 keypair from 32 random bytes. */
export async function generateKeypair(): Promise<Keypair> {
  const seed = crypto.getRandomValues(new Uint8Array(SEED_LENGTH));
  return keypairFromSeed(seed);
}

/** The keypair for a given 32-byte seed (deterministic, FIPS 204 ML-DSA.KeyGen_internal). */
export async function keypairFromSeed(seed: Uint8Array): Promise<Keypair> {
  if (seed.length !== SEED_LENGTH) throw new Error(`an ML-DSA-44 seed is ${SEED_LENGTH} bytes`);
  const publicKey = await (await mlDsaBackend()).publicKeyFromSeed(seed);
  return { publicKey: encodeMultikey(ML_DSA_44, publicKey), privateKey: bytesToBase64url(seed) };
}

/** The Multikey public key for a private key. */
export async function publicKeyOf(privateKeyB64url: string): Promise<string> {
  return (await keypairFromSeed(seedOf(privateKeyB64url))).publicKey;
}

export async function sha256Bytes(input: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", input as BufferSource));
}

/**
 * REQ-5-12 step 4 and 5: an ML-DSA-44 signature (empty context string)
 * over `bytes`, encoded as a `u` multibase string. Used for Data Integrity
 * proofs, whose signed data is the two SHA-256 digests of REQ-5-12 step 3.
 */
export async function signRawBytes(bytes: Uint8Array, privateKeyB64url: string): Promise<string> {
  const sig = await (await mlDsaBackend()).sign(seedOf(privateKeyB64url), bytes);
  return toMultibaseBase64url(sig);
}

/** REQ-5-13/REQ-5-14: verifies a `u`-encoded ML-DSA-44 signature over `bytes` with a Multikey public key. False for any malformed input. */
export async function verifyRawBytes(bytes: Uint8Array, sigMultibase: string, publicKeyMultikey: string): Promise<boolean> {
  try {
    const key = classifyKey(publicKeyMultikey);
    if (key.status !== "valid") return false;
    const sig = fromMultibaseBase64url(sigMultibase);
    if (sig.length !== key.type.signatureLength) return false;
    return await (await mlDsaBackend()).verify(key.publicKey, sig, bytes);
  } catch {
    return false;
  }
}
