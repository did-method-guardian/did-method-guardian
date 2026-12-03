import { test } from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_PBKDF2_ITERATIONS, decryptSecret, encryptSecret, encryptionKeyId, hashPassword, heldKeyContext, needsRehash, oidcKeyContext, pbkdf2Iterations, verifyCredential } from "../src/secretBox.js";

test("pbkdf2Iterations: unset or empty uses the default of 100,000", () => {
  assert.equal(DEFAULT_PBKDF2_ITERATIONS, 100_000);
  assert.equal(pbkdf2Iterations({}), 100_000);
  assert.equal(pbkdf2Iterations({ PBKDF2_ITERATIONS: "" }), 100_000);
});

test("pbkdf2Iterations: a configured value is used", () => {
  assert.equal(pbkdf2Iterations({ PBKDF2_ITERATIONS: "600000" }), 600_000);
});

test("pbkdf2Iterations: values below the default or not whole numbers are rejected", () => {
  for (const bad of ["99999", "0", "-1", "1.5", "abc", "1e9x"]) {
    assert.throws(() => pbkdf2Iterations({ PBKDF2_ITERATIONS: bad }), /PBKDF2_ITERATIONS/);
  }
});

test("hashPassword records the configured count, and older hashes still verify after it changes", async () => {
  const old = await hashPassword({}, "correct horse");
  assert.match(old, /^pbkdf2\$100000\$/);
  const raised = await hashPassword({ PBKDF2_ITERATIONS: "150000" }, "correct horse");
  assert.match(raised, /^pbkdf2\$150000\$/);
  assert.equal(await verifyCredential("correct horse", old), true);
  assert.equal(await verifyCredential("correct horse", raised), true);
  assert.equal(await verifyCredential("wrong", raised), false);
});

const KEY_A = Buffer.alloc(32, 1).toString("base64");
const KEY_B = Buffer.alloc(32, 2).toString("base64");

test("encryptSecret: v1 format with the key id, and a fresh 12-byte IV each time", async () => {
  const ctx = heldKeyContext("did:guardian:example.com:alice", "uPUB");
  const a = await encryptSecret("seed", KEY_A, ctx);
  const b = await encryptSecret("seed", KEY_A, ctx);
  const [v, kid, iv] = a.split(".");
  assert.equal(v, "v1");
  assert.equal(kid, await encryptionKeyId(KEY_A));
  assert.equal(Buffer.from(iv, "base64").length, 12);
  assert.notEqual(a, b, "a new IV for every encryption");
  assert.equal(await decryptSecret(a, KEY_A, ctx), "seed");
});

test("decryptSecret: a value moved to another row or public key, or read with another key, fails", async () => {
  const enc = await encryptSecret("seed", KEY_A, heldKeyContext("did:guardian:example.com:alice", "uPUB"));
  await assert.rejects(() => decryptSecret(enc, KEY_A, heldKeyContext("did:guardian:example.com:bob", "uPUB")));
  await assert.rejects(() => decryptSecret(enc, KEY_A, heldKeyContext("did:guardian:example.com:alice", "uOTHER")));
  await assert.rejects(() => decryptSecret(enc, KEY_A, oidcKeyContext("ML-DSA-44", "uPUB")));
  await assert.rejects(() => decryptSecret(enc, KEY_B, heldKeyContext("did:guardian:example.com:alice", "uPUB")), /encrypted under key/);
});

test("needsRehash: a bare SHA-256 digest, or PBKDF2 below the configured count, is upgraded at login", async () => {
  const h100k = await hashPassword({}, "pw");
  assert.equal(needsRehash({}, h100k), false);
  assert.equal(needsRehash({ PBKDF2_ITERATIONS: "600000" }, h100k), true);
  assert.equal(needsRehash({}, "ab".repeat(32)), true);
});
