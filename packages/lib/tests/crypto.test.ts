import { test } from "node:test";
import assert from "node:assert/strict";
import {
  generateKeypair,
  keypairFromSeed,
  publicKeyOf,
  classifyKey,
  signRawBytes,
  verifyRawBytes,
  useMlDsaBackend,
  mlDsaBackend,
  toMultibaseBase64url,
  fromMultibaseBase64url,
  ML_DSA_44,
  assertJCSSafe,
  contentRef,
  canonicalize,
  toMultibaseBase58btc,
  fromMultibaseBase58btc,
} from "../src/crypto.js";

const SEED = new Uint8Array(32).map((_, i) => i);
const MSG = new Uint8Array(64).fill(7);

function keyBytes(key: string): Uint8Array {
  return fromMultibaseBase64url(key);
}

test("generateKeypair: an ML-DSA-44 Multikey (u prefix, header 90 24, 1312-byte key) and a 32-byte seed", async () => {
  const { publicKey, privateKey } = await generateKeypair();
  assert.ok(publicKey.startsWith("u"));
  const bytes = keyBytes(publicKey);
  assert.equal(bytes.length, 2 + 1312);
  assert.deepEqual([...bytes.slice(0, 2)], [0x90, 0x24]);
  assert.equal(fromMultibaseBase64url("u" + privateKey).length, 32);
  const c = classifyKey(publicKey);
  assert.equal(c.status, "valid");
  assert.equal(await publicKeyOf(privateKey), publicKey);
});

test("both ML-DSA-44 backends derive the same key from a seed and accept each other's signatures", async (t) => {
  const backends = ["noble"] as const;
  const available: ("webcrypto" | "noble")[] = [...backends];
  await useMlDsaBackend(undefined);
  if ((await mlDsaBackend()).name === "webcrypto") available.push("webcrypto");
  else t.diagnostic("this runtime has no Web Crypto ML-DSA-44; checked @noble/post-quantum only");
  const keys = new Map<string, string>();
  const sigs = new Map<string, string>();
  for (const b of available) {
    await useMlDsaBackend(b);
    const kp = await keypairFromSeed(SEED);
    keys.set(b, kp.publicKey);
    sigs.set(b, await signRawBytes(MSG, kp.privateKey));
  }
  assert.equal(new Set(keys.values()).size, 1, "every backend derives the same public key");
  const publicKey = [...keys.values()][0];
  for (const verifier of available) {
    await useMlDsaBackend(verifier);
    for (const [signer, sig] of sigs) assert.ok(await verifyRawBytes(MSG, sig, publicKey), `${verifier} verifies ${signer}`);
  }
  await useMlDsaBackend(undefined);
});

test("signRawBytes: proofValue is u-prefixed base64url of a 2420-byte signature, and verifies", async () => {
  const kp = await keypairFromSeed(SEED);
  const sig = await signRawBytes(MSG, kp.privateKey);
  assert.equal(fromMultibaseBase64url(sig).length, ML_DSA_44.signatureLength);
  assert.ok(await verifyRawBytes(MSG, sig, kp.publicKey));
  assert.equal(await verifyRawBytes(new Uint8Array(64), sig, kp.publicKey), false, "different message");
  const other = await generateKeypair();
  assert.equal(await verifyRawBytes(MSG, sig, other.publicKey), false, "different key");
});

test("REQ-5-13: a signature of the wrong length, or non-canonically encoded, is rejected", async () => {
  const kp = await keypairFromSeed(SEED);
  const sigBytes = fromMultibaseBase64url(await signRawBytes(MSG, kp.privateKey));
  assert.equal(await verifyRawBytes(MSG, toMultibaseBase64url(sigBytes.slice(0, 2419)), kp.publicKey), false);
  assert.equal(await verifyRawBytes(MSG, toMultibaseBase64url(new Uint8Array([...sigBytes, 0])), kp.publicKey), false);
  // 2420 bytes is 3226.67 base64 characters: the last character carries
  // 4 unused bits. Setting one gives a different string for the same bytes.
  const canonical = toMultibaseBase64url(sigBytes);
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const last = alphabet.indexOf(canonical.at(-1)!);
  const tampered = canonical.slice(0, -1) + alphabet[last | 1];
  assert.notEqual(tampered, canonical);
  assert.throws(() => fromMultibaseBase64url(tampered), /non-canonical/);
  assert.equal(await verifyRawBytes(MSG, tampered, kp.publicKey), false);
  assert.equal(await verifyRawBytes(MSG, canonical + "=", kp.publicKey), false, "padding");
  assert.equal(await verifyRawBytes(MSG, "z" + canonical.slice(1), kp.publicKey), false, "wrong multibase prefix");
});

test("classifyKey: unknown key types are 'unknown' (unsupported), malformed known types are 'invalid'", async () => {
  const kp = await keypairFromSeed(SEED);
  const raw = keyBytes(kp.publicKey).slice(2);
  const withHeader = (h: number[], body = raw) => toMultibaseBase64url(new Uint8Array([...h, ...body]));
  assert.equal(classifyKey(kp.publicKey).status, "valid");
  assert.equal(classifyKey("zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169").status, "unknown", "a P-256 (z, 0x1200) key");
  assert.equal(classifyKey(withHeader([0x91, 0x24])).status, "unknown", "multicodec 0x1211 (ML-DSA-65)");
  assert.equal(classifyKey(withHeader([0x90, 0xa4, 0x00])).status, "invalid", "non-minimal varint for 0x1210");
  assert.equal(classifyKey(withHeader([0x90, 0x24], raw.slice(1))).status, "invalid", "1311-byte key");
  assert.equal(classifyKey(withHeader([0x90, 0x24], new Uint8Array([...raw, 0]))).status, "invalid", "1313-byte key");
  assert.equal(classifyKey(kp.publicKey + "=").status, "invalid", "padding");
  assert.equal(classifyKey("u!!").status, "invalid", "not base64url");
  assert.equal(classifyKey("").status, "invalid");
  assert.equal(classifyKey(42).status, "invalid");
});

test("assertJCSSafe rejects a non-integer number and a lone surrogate, but accepts ordinary content", () => {
  assert.throws(() => assertJCSSafe({ x: 1.5 }));
  assert.throws(() => assertJCSSafe({ x: "\uD800" })); // lone high surrogate, no following low surrogate
  assert.doesNotThrow(() => assertJCSSafe({ x: 1, y: "ok", z: [1, 2, { nested: "ok" }], w: null }));
});

// F-4 (audit, corrected per thoward-59's review): -0's value IS the
// integer 0 (REQ-5-2 is value-based), and JS's own
// JSON.stringify(-0) already produces "0" -- RFC 8785's own canonical
// form -- so there is no actual cross-implementation divergence to
// guard against. -0 must be accepted, not rejected.
test("assertJCSSafe accepts -0 -- its value is the integer 0, and it canonicalizes identically to 0", () => {
  assert.doesNotThrow(() => assertJCSSafe({ x: -0 }));
});

// --- WS-3.1 (audit): RFC 8785 key ordering --------------------------------

test("audit WS-3.1: object keys are sorted by UTF-16 code unit, NOT by native JS integer-like-key enumeration order", () => {
  // ECMAScript's own OwnPropertyKeys order would enumerate these as
  // "2", "10", "a" (integer-like keys ascending numerically, THEN other
  // string keys) -- RFC 8785 requires lexicographic order by UTF-16 code
  // unit instead, which is "10", "2", "a" (the character '1' < '2' < 'a').
  // A canonicalizer that builds a plain object and hands it to
  // JSON.stringify can never produce the second ordering, because a JS
  // object's own key enumeration can't be overridden -- this test fails
  // against that implementation and passes against one that emits the
  // sorted entries directly into the output string instead.
  const value = { "2": "two", "10": "ten", a: "letter" };
  assert.equal(canonicalize(value), '{"10":"ten","2":"two","a":"letter"}');
});

test("audit WS-3.1: integer-like key ordering holds at every nesting depth, inside arrays and nested objects alike", () => {
  const value = { outer: [{ "2": "two", "10": "ten" }], "20": "twenty", "3": "three" };
  assert.equal(canonicalize(value), '{"20":"twenty","3":"three","outer":[{"10":"ten","2":"two"}]}');
});

test("audit WS-3.1: canonicalize matches plain JSON.stringify whenever key order doesn't matter (sanity)", () => {
  const value = { a: 1, b: [true, false, null], c: "hello" };
  assert.equal(canonicalize(value), JSON.stringify(value));
});

test("audit WS-3.1: canonicalize rejects JCS-unsafe content itself, without a separate assertJCSSafe call", () => {
  assert.throws(() => canonicalize({ x: 1.5 }));
  assert.throws(() => canonicalize({ "\uD800": "lone surrogate in a KEY, not just a value" }));
});

test("F-4 (audit, corrected): canonicalize(-0) does not throw, and matches canonicalize(0) exactly", () => {
  assert.doesNotThrow(() => canonicalize({ x: -0 }));
  assert.equal(canonicalize({ x: -0 }), canonicalize({ x: 0 }));
});

test("audit WS-3.1: a lone surrogate in an object KEY is rejected, not just in a value", () => {
  assert.throws(() => assertJCSSafe({ "\uD800": "ok value" }));
});

// --- Fix 3: multihash anchor format ---------------------------------------

test("contentRef produces a sha2-256 multihash (0x12 0x20 prefix), base58btc, 'z'-prefixed, deterministic for identical content", async () => {
  const ref = await contentRef({ a: 1, b: "two" });
  assert.equal(ref[0], "z");
  assert.match(ref.slice(1), /^[1-9A-HJ-NP-Za-km-z]+$/);
  assert.equal(await contentRef({ b: "two", a: 1 }), ref, "key order must not affect the hash (JCS canonicalization)");
});
