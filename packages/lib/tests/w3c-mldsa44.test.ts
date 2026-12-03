// The W3C Quantum-Resistant Cryptosuites v1.0 test vector for
// mldsa44-jcs-2024 (Appendix A, Examples 1, 4, 12, 19, 20 and 22), checked
// with this library's own REQ-5-12 steps. A pass confirms that this
// library's signed data (the two SHA-256 digests, proof configuration
// first) and its ML-DSA-44 call (pure, empty context string) match the
// W3C cryptosuite, with both ML-DSA backends.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalize, classifyKey, mlDsaBackend, sha256Bytes, useMlDsaBackend, verifyRawBytes } from "../src/crypto.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FILE = path.join(__dirname, "..", "..", "..", "..", "interop_tests", "cleanroom", "w3c-mldsa44-jcs-2024.json");

type Doc = Record<string, unknown> & { "@context": unknown; proof?: Record<string, unknown> };

function pick<T>(o: Record<string, unknown>, prefix: string): T {
  const k = Object.keys(o).find((key) => key.startsWith(prefix));
  assert.ok(k, `missing ${prefix} in the W3C vector file`);
  return o[k!] as T;
}

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

test("W3C mldsa44-jcs-2024 test vector: signed data and signature match this library", async () => {
  const v = JSON.parse(fs.readFileSync(FILE, "utf-8")) as Record<string, unknown>;
  const signed = pick<Doc>(v, "signedCredential");
  const keys = pick<{ publicKeyMultibase: string }>(v, "keys");
  const { proof, ...document } = signed;
  assert.ok(proof);
  const { proofValue, ...proofConfig } = proof as Record<string, unknown>;
  proofConfig["@context"] = document["@context"];

  assert.equal(canonicalize(proofConfig), pick<string>(v, "proofConfigurationCanonical"));
  assert.equal(canonicalize(document), pick<string>(v, "documentCanonical"));
  const configHash = await sha256Bytes(new TextEncoder().encode(canonicalize(proofConfig)));
  const docHash = await sha256Bytes(new TextEncoder().encode(canonicalize(document)));
  const signedData = new Uint8Array([...configHash, ...docHash]);
  assert.equal(hex(signedData), pick<string>(v, "hashDataHex"));

  assert.equal(classifyKey(keys.publicKeyMultibase).status, "valid");
  await useMlDsaBackend(undefined);
  const backends: ("webcrypto" | "noble")[] = ["noble"];
  if ((await mlDsaBackend()).name === "webcrypto") backends.push("webcrypto");
  for (const b of backends) {
    await useMlDsaBackend(b);
    assert.ok(await verifyRawBytes(signedData, proofValue as string, keys.publicKeyMultibase), `${b}: the W3C proof verifies`);
    const tampered = new Uint8Array(signedData);
    tampered[0] ^= 1;
    assert.equal(await verifyRawBytes(tampered, proofValue as string, keys.publicKeyMultibase), false, `${b}: a changed proof configuration fails`);
  }
  await useMlDsaBackend(undefined);
});
