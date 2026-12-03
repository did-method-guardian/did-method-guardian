import { test } from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_PBKDF2_ITERATIONS, hashPassword, pbkdf2Iterations, verifyCredential } from "../src/secretBox.js";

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
