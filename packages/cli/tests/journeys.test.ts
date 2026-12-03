// End-to-end journey tests (how-to review follow-up, item B): the
// documented how-to flows, run as the documented commands, against a
// real, local wrangler dev instance with a scratch D1 -- never a live
// registrar. The user's own principle: security hardening must never
// make a feature stop working, so these are exactly the flows the
// how-to guides walk through, not a reimplementation of what the CLI
// commands do internally.
//
// Each journey builds `program` the same way src/index.ts does and
// calls `program.parseAsync(["node", "did-guardian", ...argv])` with
// the literal argv a person would type -- this goes through
// commander's own argv parsing (catching flag/argument-order/output
// mismatches a direct function call would miss), while staying
// in-process against this file's own wrangler-dev + fetch-rewrite
// harness (the same convention guardian-add.test.ts/
// registrar-client.test.ts already use). `key take-custody <ward-did>`
// specifically needs -y: lacking that, it falls back to an interactive
// readline prompt on process.stdin, which this harness never answers.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { Command } from "commander";
import { verifyRawBytes, toMultibaseBase64url, ML_DSA_44 } from "@did-guardian/lib";
import { registerKeyCommand } from "../src/commands/key.js";
import { registerCreateCommand } from "../src/commands/create.js";
import { registerRegisterCommand } from "../src/commands/register.js";
import { registerResolveCommand } from "../src/commands/resolve.js";
import { registerLoginCommand } from "../src/commands/login.js";
import { registerGuardianCommand } from "../src/commands/guardian.js";
import { registerOperationCommand } from "../src/commands/operation.js";
import type { Operation } from "@did-guardian/lib";

const PORT = 20799 + Math.floor(Math.random() * 1000);
const DOMAIN = "guardianspec.org";
const SERVER_DIR = path.resolve(import.meta.dirname, "..", "..", "..", "server");
let persistDir: string;
let devProcess: ChildProcessWithoutNullStreams;

const realFetch = globalThis.fetch;
globalThis.fetch = ((url: string | URL, init?: RequestInit) => {
  const rewritten = typeof url === "string" ? url.replace(`https://${DOMAIN}`, `http://localhost:${PORT}`) : url;
  return realFetch(rewritten, init);
}) as typeof fetch;

function run(cmd: string, args: string[]): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { cwd: SERVER_DIR, stdio: "ignore" });
    child.on("exit", (code) => (code === 0 ? resolve() : reject(new Error(`${cmd} ${args.join(" ")} exited ${code}`))));
    child.on("error", reject);
  });
}

async function waitForReady(timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await realFetch(`http://localhost:${PORT}/.well-known/guardian/_`);
      if (r.status === 404 || r.status === 200) return;
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error("wrangler dev did not become ready in time");
}

before(async () => {
  persistDir = mkdtempSync(path.join(tmpdir(), "guardian-cli-journeys-test-"));
  await run("npx", ["wrangler", "d1", "migrations", "apply", "guardian-server", "--local", "--persist-to", persistDir]);
  devProcess = spawn("npx", [
    "wrangler", "dev", "--port", String(PORT), "--persist-to", persistDir,
    // Test-only values, so the suite needs no gitignored .dev.vars.
    "--var", `KEY_ENCRYPTION_KEY:${randomBytes(32).toString("base64")}`,
    "--var", "EMAIL_PROVIDER:log",
  ], { cwd: SERVER_DIR, stdio: "pipe", detached: true });
  devProcess.stdout.on("data", () => {});
  devProcess.stderr.on("data", () => {});
  await waitForReady(30_000);
});

after(async () => {
  // Stop wrangler and everything it started (npx -> wrangler -> workerd),
  // not only npx; otherwise the test process never exits on Linux.
  if (devProcess?.pid) {
    try {
      process.kill(-devProcess.pid, "SIGTERM");
    } catch {
      // already gone
    }
  }
  devProcess?.stdout.destroy();
  devProcess?.stderr.destroy();
  rmSync(persistDir, { recursive: true, force: true });
});

function uniqueName(prefix: string): string {
  return `${prefix}${Date.now().toString(36)}${Math.floor(Math.random() * 1000)}`;
}

// Each test gets its own config dir (session.json, keys/, anchors.json) --
// commands within ONE test share it, matching a real person's single CLI
// session, but no state leaks between tests even though they all run in
// this same process.
let configDir: string;
beforeEach(() => {
  configDir = mkdtempSync(path.join(tmpdir(), "guardian-cli-journeys-config-"));
  process.env.XDG_CONFIG_HOME = configDir;
});

function buildProgram(): Command {
  const program = new Command();
  program.name("did-guardian").exitOverride();
  registerKeyCommand(program);
  registerCreateCommand(program);
  registerRegisterCommand(program);
  registerResolveCommand(program);
  registerLoginCommand(program);
  registerGuardianCommand(program);
  registerOperationCommand(program);
  return program;
}

/** Runs one CLI command with the literal argv a person would type -- same error handling as src/index.ts's own top-level .catch(). */
async function cli(argv: string[]): Promise<{ stdout: string; exitCode: number }> {
  const program = buildProgram();
  const lines: string[] = [];
  const origLog = console.log;
  const origError = console.error;
  console.log = (...args: unknown[]) => void lines.push(args.map(String).join(" "));
  console.error = (...args: unknown[]) => void lines.push(args.map(String).join(" "));
  process.exitCode = undefined;
  try {
    await program.parseAsync(["node", "did-guardian", ...argv]);
  } catch (e) {
    if (e instanceof Error) lines.push(`Error: ${e.message}`);
    process.exitCode = 1;
  } finally {
    console.log = origLog;
    console.error = origError;
  }
  const exitCode = process.exitCode ?? 0;
  process.exitCode = undefined;
  return { stdout: lines.join("\n"), exitCode };
}

function extractLoginSecret(stdout: string): string {
  // Matches both register.ts's own "Login secret (shown once -- ...):"
  // and guardian.ts's recover --held "New login secret for <did> (shown
  // once -- ...):" -- same shape, different leading words.
  const m = /[Ll]ogin secret[^(]*\(shown once[^)]*\):\n(\S+)/.exec(stdout);
  assert.ok(m, `expected a login secret in:\n${stdout}`);
  return m![1];
}

/** "guardian adopt"'s own success output embeds the pending id as the last token of its suggested follow-up command, not a bare "Pending id: X" line. */
function extractAdoptPendingId(stdout: string): string {
  const m = /guardian confirm-adopt \S+ (\S+)/.exec(stdout);
  assert.ok(m, `expected a pending id in:\n${stdout}`);
  return m![1];
}

function extractPendingId(stdout: string): string {
  const m = /Pending id: (\S+)/.exec(stdout);
  assert.ok(m, `expected a pending id in:\n${stdout}`);
  return m![1];
}

test("journey: register (held) -> resolve", async () => {
  const name = uniqueName("jreg");
  const { stdout: registerOut, exitCode: registerExit } = await cli(["register", name, "--registrar", DOMAIN]);
  assert.equal(registerExit, 0, registerOut);
  const did = `did:guardian:${DOMAIN}:${name}`;
  assert.match(registerOut, new RegExp(`Created ${did}`));

  const { stdout: resolveOut, exitCode: resolveExit } = await cli(["resolve", did, "--json"]);
  assert.equal(resolveExit, 0, resolveOut);
  const doc = JSON.parse(resolveOut) as { id: string; verificationMethod: unknown[] };
  assert.equal(doc.id, did);
  assert.equal(doc.verificationMethod.length, 1);
});

test("journey: create (self-held) -> resolve with a pin (first resolution pins, second matches)", async () => {
  const name = uniqueName("jcreate");
  await cli(["key", "generate", "jcreate-key"]);
  const { stdout: createOut, exitCode: createExit } = await cli(["create", name, "--registrar", DOMAIN, "--key", "jcreate-key"]);
  assert.equal(createExit, 0, createOut);
  const did = `did:guardian:${DOMAIN}:${name}`;
  assert.match(createOut, new RegExp(`${did} is live\\.`));

  const { stdout: firstResolve, exitCode: firstExit } = await cli(["resolve", did]);
  assert.equal(firstExit, 0, firstResolve);
  assert.match(firstResolve, /First resolution of .* -- pinned anchor/);

  const { stdout: secondResolve, exitCode: secondExit } = await cli(["resolve", did]);
  assert.equal(secondExit, 0, secondResolve);
  assert.match(secondResolve, /matches the pin from the anchor seen before/);
});

test("journey: adopt + confirm-adopt (both registrar-held)", async () => {
  const guardianName = uniqueName("jadoptg");
  const wardName = uniqueName("jadoptw");
  const guardianDid = `did:guardian:${DOMAIN}:${guardianName}`;
  const wardDid = `did:guardian:${DOMAIN}:${wardName}`;

  const guardianReg = await cli(["register", guardianName, "--registrar", DOMAIN]);
  const guardianSecret = extractLoginSecret(guardianReg.stdout);
  const wardReg = await cli(["register", wardName, "--registrar", DOMAIN]);
  const wardSecret = extractLoginSecret(wardReg.stdout);

  const guardianLogin = await cli(["login", guardianDid, "--login-secret", guardianSecret]);
  assert.equal(guardianLogin.exitCode, 0, guardianLogin.stdout);

  const adopt = await cli(["guardian", "adopt", wardDid]);
  assert.equal(adopt.exitCode, 0, adopt.stdout);
  assert.match(adopt.stdout, new RegExp(`accepted ${wardDid} as its own ward`));
  const pendingId = extractAdoptPendingId(adopt.stdout);

  // "one active login at a time" (state.ts) -- logging in as the ward
  // replaces the guardian's own session, same as a person switching
  // accounts in their own terminal between the two steps of adopt.
  const wardLogin = await cli(["login", wardDid, "--login-secret", wardSecret]);
  assert.equal(wardLogin.exitCode, 0, wardLogin.stdout);

  const confirm = await cli(["guardian", "confirm-adopt", wardDid, pendingId, "-y"]);
  assert.equal(confirm.exitCode, 0, confirm.stdout);
  assert.match(confirm.stdout, new RegExp(`${wardDid} now has ${guardianDid} as a guardian`));
});

test("journey: create --guardian (self-held combined create+guardian, D3)", async () => {
  const guardianName = uniqueName("jcgg");
  const wardName = uniqueName("jcgw");
  const guardianDid = `did:guardian:${DOMAIN}:${guardianName}`;

  await cli(["key", "generate", "jcgg-key"]);
  const guardianCreate = await cli(["create", guardianName, "--registrar", DOMAIN, "--key", "jcgg-key"]);
  assert.equal(guardianCreate.exitCode, 0, guardianCreate.stdout);

  await cli(["key", "generate", "jcgw-key"]);
  const wardCreate = await cli(["create", wardName, "--registrar", DOMAIN, "--key", "jcgw-key", "--guardian", guardianDid, "--guardian-key", "jcgg-key"]);
  assert.equal(wardCreate.exitCode, 0, wardCreate.stdout);
  assert.match(wardCreate.stdout, new RegExp(`Guardian: ${guardianDid}`));
});

test("journey: take-custody (ends a registrar's custody of a held ward's key)", async () => {
  const name = uniqueName("jtc");
  const did = `did:guardian:${DOMAIN}:${name}`;
  const reg = await cli(["register", name, "--registrar", DOMAIN]);
  const secret = extractLoginSecret(reg.stdout);
  const login = await cli(["login", did, "--login-secret", secret]);
  assert.equal(login.exitCode, 0, login.stdout);

  const takeCustody = await cli(["key", "take-custody", did, "-y"]);
  assert.equal(takeCustody.exitCode, 0, takeCustody.stdout);
  assert.match(takeCustody.stdout, new RegExp(`${did} now holds its key`));

  // This registrar must genuinely no longer be able to sign for it --
  // the old login_secret (take-custody's own side effect, same as any
  // other keys-changing update) is dead, so logging in again fails.
  const loginAgain = await cli(["login", did, "--login-secret", secret]);
  assert.notEqual(loginAgain.exitCode, 0);
});

test("journey: guardian recover, one guardian (local key, self-held ward)", async () => {
  const guardianName = uniqueName("jrecg");
  const wardName = uniqueName("jrecw");
  const guardianDid = `did:guardian:${DOMAIN}:${guardianName}`;
  const wardDid = `did:guardian:${DOMAIN}:${wardName}`;

  await cli(["key", "generate", "jrecg-key"]);
  await cli(["create", guardianName, "--registrar", DOMAIN, "--key", "jrecg-key"]);
  await cli(["key", "generate", "jrecw-key"]);
  await cli(["create", wardName, "--registrar", DOMAIN, "--key", "jrecw-key", "--guardian", guardianDid, "--guardian-key", "jrecg-key"]);

  const recover = await cli(["guardian", "recover", wardDid, guardianDid, "--guardian-key", "jrecg-key", "--submit"]);
  assert.equal(recover.exitCode, 0, recover.stdout);
  assert.match(recover.stdout, /Submitted and accepted/);

  const resolveAfter = await cli(["resolve", wardDid, "--json"]);
  const docAfter = JSON.parse(resolveAfter.stdout) as { verificationMethod: Array<{ publicKeyMultibase: string }> };
  assert.equal(docAfter.verificationMethod.length, 1, "recovery replaces the ward's keys wholesale");
});

test("journey: guardian recover --held (pending spec approval; item 3, registrar-held ward)", async () => {
  const guardianName = uniqueName("jrecheldg");
  const wardName = uniqueName("jrecheldw");
  const guardianDid = `did:guardian:${DOMAIN}:${guardianName}`;
  const wardDid = `did:guardian:${DOMAIN}:${wardName}`;

  const guardianReg = await cli(["register", guardianName, "--registrar", DOMAIN]);
  const guardianSecret = extractLoginSecret(guardianReg.stdout);
  const wardReg = await cli(["register", wardName, "--registrar", DOMAIN]);
  const wardSecret = extractLoginSecret(wardReg.stdout);

  await cli(["login", guardianDid, "--login-secret", guardianSecret]);
  const adopt = await cli(["guardian", "adopt", wardDid]);
  const pendingId = extractAdoptPendingId(adopt.stdout);
  await cli(["login", wardDid, "--login-secret", wardSecret]);
  await cli(["guardian", "confirm-adopt", wardDid, pendingId, "-y"]);

  // Back to the guardian's own session for the recovery itself --
  // requireSessionFor only checks the session's own registrar, not
  // that it equals guardianDid specifically, but "guardian recover
  // --held" itself does check that the logged-in identity IS the
  // guardian named on the command line.
  await cli(["login", guardianDid, "--login-secret", guardianSecret]);
  const recover = await cli(["guardian", "recover", wardDid, guardianDid, "--held"]);
  assert.equal(recover.exitCode, 0, recover.stdout);
  assert.match(recover.stdout, /Finalized -- .* has a new, registrar-generated key/);
  const newSecret = extractLoginSecret(recover.stdout);
  assert.notEqual(newSecret, wardSecret);

  const loginWithNew = await cli(["login", wardDid, "--login-secret", newSecret]);
  assert.equal(loginWithNew.exitCode, 0, "the reissued login secret from a held-ward recovery must actually work");
});

test("journey: guardian deactivate, policy.deactivation.by \"both\" (default), the ward co-signing via --held", async () => {
  const guardianName = uniqueName("jdbg");
  const wardName = uniqueName("jdbw");
  const guardianDid = `did:guardian:${DOMAIN}:${guardianName}`;
  const wardDid = `did:guardian:${DOMAIN}:${wardName}`;

  const guardianReg = await cli(["register", guardianName, "--registrar", DOMAIN]);
  const guardianSecret = extractLoginSecret(guardianReg.stdout);
  const wardReg = await cli(["register", wardName, "--registrar", DOMAIN]);
  const wardSecret = extractLoginSecret(wardReg.stdout);

  await cli(["login", guardianDid, "--login-secret", guardianSecret]);
  const adopt = await cli(["guardian", "adopt", wardDid]);
  const adoptPendingId = extractAdoptPendingId(adopt.stdout);
  await cli(["login", wardDid, "--login-secret", wardSecret]);
  await cli(["guardian", "confirm-adopt", wardDid, adoptPendingId, "-y"]);

  // The guardian proposes the deactivate with its own held key --
  // policy.deactivation.by "both" (the default) needs the ward's own
  // key too, so this alone can only ever collect.
  await cli(["login", guardianDid, "--login-secret", guardianSecret]);
  const propose = await cli(["guardian", "deactivate", wardDid, guardianDid, "--held", "-y"]);
  assert.equal(propose.exitCode, 0, propose.stdout);
  assert.match(propose.stdout, /Proposed -- not yet enough approvals/);
  const pendingId = extractPendingId(propose.stdout);

  // The ward co-signs with ITS own held key, finishing it.
  await cli(["login", wardDid, "--login-secret", wardSecret]);
  const sign = await cli(["operation", "sign", pendingId, "--registrar", DOMAIN, "--held", "-y"]);
  assert.equal(sign.exitCode, 0, sign.stdout);
  assert.match(sign.stdout, /Finalized and accepted/);

  const resolveAfter = await cli(["resolve", wardDid, "--json"]);
  const docAfter = JSON.parse(resolveAfter.stdout) as { verificationMethod?: unknown[] };
  assert.equal(docAfter.verificationMethod, undefined);
});

test("journey: guardian deactivate, policy.deactivation.by \"guardians\" (no ward key needed)", async () => {
  const guardianName = uniqueName("jdgg");
  const wardName = uniqueName("jdgw");
  const guardianDid = `did:guardian:${DOMAIN}:${guardianName}`;
  const wardDid = `did:guardian:${DOMAIN}:${wardName}`;

  await cli(["key", "generate", "jdgg-key"]);
  await cli(["create", guardianName, "--registrar", DOMAIN, "--key", "jdgg-key"]);
  await cli(["key", "generate", "jdgw-key"]);
  await cli(["create", wardName, "--registrar", DOMAIN, "--key", "jdgw-key", "--guardian", guardianDid, "--guardian-key", "jdgg-key"]);

  const { operationHash } = await import("@did-guardian/lib");
  const logResp = (await (await fetch(`https://${DOMAIN}/.well-known/guardian/${wardName}/log`)).json()) as Operation[];
  const prev = await operationHash(logResp[logResp.length - 1]);
  const setPolicyFile = path.join(configDir, "setpolicy.json");
  writeFileSync(
    setPolicyFile,
    JSON.stringify({
      type: "setPolicy",
      policy: { membership: "majority", recovery: "majority", removal: "majority", deactivation: { by: "guardians", threshold: "majority" }, orphan: "deactivate" },
      successor: null,
      prev,
    }),
  );

  // Needs the ward's own key AND (N=1) the guardian's membership
  // approval -- propose with the ward's key first (collects, not
  // enough alone), then the guardian signs to finish it.
  const propose = await cli(["operation", "propose", wardDid, "--file", setPolicyFile, "--key", "jdgw-key"]);
  assert.equal(propose.exitCode, 0, propose.stdout);
  assert.match(propose.stdout, /Collecting/);
  const pendingId = extractPendingId(propose.stdout);
  const sign = await cli(["operation", "sign", pendingId, "--registrar", DOMAIN, "--key", "jdgg-key", "-y"]);
  assert.equal(sign.exitCode, 0, sign.stdout);
  assert.match(sign.stdout, /Finalized and accepted/);

  // Now deactivate with ONLY the guardian's key -- no --ward-key at
  // all, which "both" (the default) could never accept.
  const deactivate = await cli(["guardian", "deactivate", wardDid, guardianDid, "--guardian-key", "jdgg-key", "--submit", "-y"]);
  assert.equal(deactivate.exitCode, 0, deactivate.stdout);
  assert.match(deactivate.stdout, /Submitted and accepted/);
});

test("journey: managed-identity /register (bearer token names the consenting guardian)", async () => {
  // This flow isn't CLI-driven -- the how-to guides document it as a
  // direct HTTP call from the platform acting on an authenticated
  // user's behalf (packages/server's own README/§9), using an access
  // token this test mints the same way a real OIDC client would.
  const guardianName = uniqueName("jmig");
  const guardianReg = await cli(["register", guardianName, "--registrar", DOMAIN]);
  const guardianSecret = extractLoginSecret(guardianReg.stdout);
  const guardianDid = `did:guardian:${DOMAIN}:${guardianName}`;

  const clientResp = await fetch(`https://${DOMAIN}/oauth/register-client`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: ["https://rp.example/cb"], token_endpoint_auth_method: "none" }),
  });
  const client = (await clientResp.json()) as { client_id: string };

  const { createHash, randomBytes } = await import("node:crypto");
  const b64url = (buf: Buffer) => buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const verifier = b64url(randomBytes(32));
  const challenge = b64url(createHash("sha256").update(verifier).digest());
  const authorizeUrl = `https://${DOMAIN}/authorize?${new URLSearchParams({ client_id: client.client_id, redirect_uri: "https://rp.example/cb", response_type: "code", scope: "openid create:managed-identity", code_challenge: challenge, code_challenge_method: "S256" })}`;
  const loginResp = await fetch(authorizeUrl, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, redirect: "manual", body: new URLSearchParams({ name: guardianName, login_secret: guardianSecret, return_to: "/account" }) });
  const cookie = /gw_session=([^;]+)/.exec(loginResp.headers.get("set-cookie") ?? "")![1];
  const consentResp = await fetch(authorizeUrl, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", cookie: `gw_session=${cookie}` }, redirect: "manual", body: new URLSearchParams({ consent: "allow" }) });
  const code = new URL(consentResp.headers.get("location")!).searchParams.get("code")!;
  const tokenResp = await fetch(`https://${DOMAIN}/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: "https://rp.example/cb", code_verifier: verifier, client_id: client.client_id }) });
  const tok = (await tokenResp.json()) as { access_token: string };

  const registerResp = await fetch(`https://${DOMAIN}/register`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${tok.access_token}` },
    body: JSON.stringify({ name: uniqueName("jmiward") }),
  });
  assert.equal(registerResp.status, 201);
  const body = (await registerResp.json()) as { guardian?: string };
  assert.equal(body.guardian, guardianDid);
});

test("journey: token exchange (act as a managed identity, scoped to a subset of the caller's own granted scope)", async () => {
  const guardianName = uniqueName("jtexg");
  const guardianReg = await cli(["register", guardianName, "--registrar", DOMAIN]);
  const guardianSecret = extractLoginSecret(guardianReg.stdout);
  const guardianDid = `did:guardian:${DOMAIN}:${guardianName}`;

  const clientResp = await fetch(`https://${DOMAIN}/oauth/register-client`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: ["https://rp.example/cb"], token_endpoint_auth_method: "none" }) });
  const client = (await clientResp.json()) as { client_id: string };
  const { createHash, randomBytes } = await import("node:crypto");
  const b64url = (buf: Buffer) => buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const verifier = b64url(randomBytes(32));
  const challenge = b64url(createHash("sha256").update(verifier).digest());
  const authorizeUrl = `https://${DOMAIN}/authorize?${new URLSearchParams({ client_id: client.client_id, redirect_uri: "https://rp.example/cb", response_type: "code", scope: "openid create:managed-identity", code_challenge: challenge, code_challenge_method: "S256" })}`;
  const loginResp = await fetch(authorizeUrl, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, redirect: "manual", body: new URLSearchParams({ name: guardianName, login_secret: guardianSecret, return_to: "/account" }) });
  const cookie = /gw_session=([^;]+)/.exec(loginResp.headers.get("set-cookie") ?? "")![1];
  const consentResp = await fetch(authorizeUrl, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", cookie: `gw_session=${cookie}` }, redirect: "manual", body: new URLSearchParams({ consent: "allow" }) });
  const code = new URL(consentResp.headers.get("location")!).searchParams.get("code")!;
  const tokenResp = await fetch(`https://${DOMAIN}/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: "https://rp.example/cb", code_verifier: verifier, client_id: client.client_id }) });
  const tok = (await tokenResp.json()) as { access_token: string };

  const registerResp = await fetch(`https://${DOMAIN}/register`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${tok.access_token}` }, body: JSON.stringify({ name: uniqueName("jtexward") }) });
  const registered = (await registerResp.json()) as { did: string };

  const exchange = await fetch(`https://${DOMAIN}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:token-exchange", subject_token: tok.access_token, resource: registered.did, client_id: client.client_id, scope: "openid" }),
  });
  assert.equal(exchange.status, 200);
  const exchanged = (await exchange.json()) as { access_token: string };
  assert.ok(exchanged.access_token);
});

test("journey: a deactivated identity is refused at CLI login too, not only at the raw HTTP layer", async () => {
  const name = uniqueName("jdead");
  const did = `did:guardian:${DOMAIN}:${name}`;
  const reg = await cli(["register", name, "--registrar", DOMAIN]);
  const secret = extractLoginSecret(reg.stdout);
  await cli(["login", did, "--login-secret", secret]);

  const { operationHash } = await import("@did-guardian/lib");
  const logResp = (await (await fetch(`https://${DOMAIN}/.well-known/guardian/${name}/log`)).json()) as Operation[];
  const prev = await operationHash(logResp[logResp.length - 1]);
  const deactivateFile = path.join(configDir, "self-deactivate.json");
  writeFileSync(deactivateFile, JSON.stringify({ type: "deactivate", prev }));
  const deactivate = await cli(["operation", "propose", did, "--file", deactivateFile, "--held"]);
  assert.equal(deactivate.exitCode, 0, deactivate.stdout);
  assert.match(deactivate.stdout, /Finalized and accepted/);

  const loginAgain = await cli(["login", did, "--login-secret", secret]);
  assert.notEqual(loginAgain.exitCode, 0, "a deactivated identity's own login must fail from the CLI, same as it does over raw HTTP (packages/server/tests/http-endpoints.test.ts's own item 1 coverage)");
});

test("journey: recover a self-held ward via operation propose + sign (recover-lost-key, several-guardians path)", async () => {
  // The guide's multi-signer path: generate the new key, write the
  // update to a file, propose it signed by the new key, have each
  // guardian sign, check status in between.
  const guardianName = uniqueName("jmsg");
  const wardName = uniqueName("jmsw");
  const guardianDid = `did:guardian:${DOMAIN}:${guardianName}`;
  const wardDid = `did:guardian:${DOMAIN}:${wardName}`;

  await cli(["key", "generate", "jmsg-key"]);
  await cli(["create", guardianName, "--registrar", DOMAIN, "--key", "jmsg-key"]);
  await cli(["key", "generate", "jmsw-key"]);
  await cli(["create", wardName, "--registrar", DOMAIN, "--key", "jmsw-key", "--guardian", guardianDid, "--guardian-key", "jmsg-key"]);

  const gen = await cli(["key", "generate", "alice-recovered"]);
  const newPub = /Public key \(Multikey\): (\S+)/.exec(gen.stdout)![1];

  const { operationHash } = await import("@did-guardian/lib");
  const log = (await (await fetch(`https://${DOMAIN}/.well-known/guardian/${wardName}/log`)).json()) as Operation[];
  const prev = await operationHash(log[log.length - 1]);
  const updateFile = path.join(configDir, "update.json");
  writeFileSync(updateFile, JSON.stringify({ type: "update", keys: [newPub], services: [], alsoKnownAs: [], prev }));

  const propose = await cli(["operation", "propose", wardDid, "--file", updateFile, "--key", "alice-recovered"]);
  assert.equal(propose.exitCode, 0, propose.stdout);
  const pendingId = extractPendingId(propose.stdout);

  const status = await cli(["operation", "status", pendingId, "--registrar", DOMAIN]);
  assert.equal(status.exitCode, 0, status.stdout);
  assert.match(status.stdout, new RegExp(`For: ${wardDid}`));

  const sign = await cli(["operation", "sign", pendingId, "--registrar", DOMAIN, "--key", "jmsg-key", "-y"]);
  assert.equal(sign.exitCode, 0, sign.stdout);
  assert.match(sign.stdout, /Finalized and accepted/);

  const after = JSON.parse((await cli(["resolve", wardDid, "--json"])).stdout) as { verificationMethod: Array<{ publicKeyMultibase: string }> };
  assert.deepEqual(after.verificationMethod.map((v) => v.publicKeyMultibase), [newPub]);
});

test("journey: custom OIDC login (custom-oidc-login guide: discovery, confidential client, PKCE, tokens, userinfo, refresh)", async () => {
  const name = uniqueName("joidc");
  const did = `did:guardian:${DOMAIN}:${name}`;
  const secret = extractLoginSecret((await cli(["register", name, "--registrar", DOMAIN])).stdout);

  // 1. Check the provider.
  const disco = (await (await fetch(`https://${DOMAIN}/.well-known/openid-configuration`)).json()) as { issuer: string; code_challenge_methods_supported: string[]; scopes_supported: string[]; id_token_signing_alg_values_supported: string[] };
  assert.equal(disco.issuer, `https://${DOMAIN}`);
  assert.deepEqual(disco.id_token_signing_alg_values_supported, ["ML-DSA-44", "ES256"]);
  const jwks = (await (await fetch(`https://${DOMAIN}/.well-known/jwks.json`)).json()) as { keys: Array<{ kty: string; alg: string; kid: string; pub?: string }> };
  assert.deepEqual(jwks.keys.map((k) => `${k.kty}/${k.alg}`), ["AKP/ML-DSA-44", "EC/ES256"]);
  // Verifies a JWT signed with the registrar's ML-DSA-44 key (RFC 9964), independently of the registrar's own code.
  const verifyMlDsaJwt = async (jwt: string): Promise<boolean> => {
    const [h, p, sig] = jwt.split(".");
    const kid = (JSON.parse(Buffer.from(h, "base64url").toString()) as { kid: string }).kid;
    const jwk = jwks.keys.find((k) => k.kid === kid && k.alg === "ML-DSA-44");
    if (!jwk?.pub) return false;
    const multikey = toMultibaseBase64url(new Uint8Array([...ML_DSA_44.header, ...Buffer.from(jwk.pub, "base64url")]));
    return verifyRawBytes(new TextEncoder().encode(`${h}.${p}`), "u" + sig, multikey);
  };
  assert.deepEqual(disco.code_challenge_methods_supported, ["S256"]);
  assert.deepEqual(disco.scopes_supported, ["openid", "email", "create:managed-identity"]);

  // 2. Register a confidential client.
  const reg = await fetch(`https://${DOMAIN}/oauth/register-client`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: ["https://rp.example/cb"], client_name: "My App" }) });
  const client = (await reg.json()) as { client_id: string; client_secret: string; token_endpoint_auth_method: string; registration_access_token: string; registration_client_uri: string };
  assert.equal(client.token_endpoint_auth_method, "client_secret_basic");
  assert.ok(client.client_secret && client.registration_access_token);
  const readBack = await fetch(client.registration_client_uri, { headers: { authorization: `Bearer ${client.registration_access_token}` } });
  assert.equal(readBack.status, 200);

  // 4. Sign in, with the name@domain form the guide says the field accepts.
  const { createHash, randomBytes } = await import("node:crypto");
  const b64url = (buf: Buffer) => buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const verifier = b64url(randomBytes(32));
  const challenge = b64url(createHash("sha256").update(verifier).digest());
  const authorizeUrl = `https://${DOMAIN}/authorize?${new URLSearchParams({ client_id: client.client_id, redirect_uri: "https://rp.example/cb", response_type: "code", scope: "openid email", code_challenge: challenge, code_challenge_method: "S256", state: "s1" })}`;
  const loginResp = await fetch(authorizeUrl, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, redirect: "manual", body: new URLSearchParams({ name: `${name}@${DOMAIN}`, login_secret: secret }) });
  const cookie = /gw_session=([^;]+)/.exec(loginResp.headers.get("set-cookie") ?? "");
  assert.ok(cookie, `login with name@domain failed: ${loginResp.status}`);
  const consentResp = await fetch(authorizeUrl, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", cookie: `gw_session=${cookie![1]}` }, redirect: "manual", body: new URLSearchParams({ consent: "allow" }) });
  const code = new URL(consentResp.headers.get("location")!).searchParams.get("code")!;
  assert.ok(code);

  const basic = `Basic ${Buffer.from(`${client.client_id}:${client.client_secret}`).toString("base64")}`;
  const tokenResp = await fetch(`https://${DOMAIN}/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", authorization: basic }, body: new URLSearchParams({ grant_type: "authorization_code", code, redirect_uri: "https://rp.example/cb", code_verifier: verifier }) });
  assert.equal(tokenResp.status, 200);
  const tok = (await tokenResp.json()) as { id_token: string; access_token: string; refresh_token: string; expires_in: number };
  assert.ok(tok.id_token && tok.access_token && tok.refresh_token);

  // Result: claims and validation rules the guide states.
  const claims = (jwt: string) => JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString()) as Record<string, unknown>;
  const alg = (jwt: string) => (JSON.parse(Buffer.from(jwt.split(".")[0], "base64url").toString()) as { alg: string }).alg;
  assert.equal(alg(tok.id_token), "ES256", "ID tokens default to ES256 for relying-party compatibility");
  assert.equal(alg(tok.access_token), "ML-DSA-44", "access tokens are always ML-DSA-44");
  assert.ok(await verifyMlDsaJwt(tok.access_token), "the access token verifies with the published ML-DSA-44 key");
  for (const t of [tok.id_token, tok.access_token]) {
    const c = claims(t);
    assert.equal(c.iss, `https://${DOMAIN}`);
    assert.equal(c.sub, did);
    assert.equal(c.aud, client.client_id);
    assert.equal(c.exp as number - (c.iat as number), 3600);
  }
  assert.equal(claims(tok.access_token).typ, "access");

  const ui = await fetch(`https://${DOMAIN}/userinfo`, { headers: { authorization: `Bearer ${tok.access_token}` } });
  assert.equal(ui.status, 200);
  const info = (await ui.json()) as { sub: string; name: string; email?: string };
  assert.equal(info.sub, did);
  assert.equal(info.name, name);
  assert.equal(info.email, undefined, "no email claim without a verified forwarding address");

  const withIdToken = await fetch(`https://${DOMAIN}/userinfo`, { headers: { authorization: `Bearer ${tok.id_token}` } });
  assert.equal(withIdToken.status, 401, "the registrar's endpoints reject an ID token");

  // Refresh tokens rotate on each use.
  const refresh = await fetch(`https://${DOMAIN}/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", authorization: basic }, body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: tok.refresh_token }) });
  assert.equal(refresh.status, 200);
  const refreshed = (await refresh.json()) as { refresh_token: string };
  assert.ok(refreshed.refresh_token && refreshed.refresh_token !== tok.refresh_token);

  // A client that asks for ML-DSA-44 ID tokens gets them.
  const pqReg = await fetch(`https://${DOMAIN}/oauth/register-client`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: ["https://rp.example/cb"], client_name: "PQ App", id_token_signed_response_alg: "ML-DSA-44" }) });
  const pqClient = (await pqReg.json()) as { client_id: string; client_secret: string; id_token_signed_response_alg: string };
  assert.equal(pqClient.id_token_signed_response_alg, "ML-DSA-44");
  const pqAuthorizeUrl = authorizeUrl.replace(`client_id=${client.client_id}`, `client_id=${pqClient.client_id}`);
  const pqConsent = await fetch(pqAuthorizeUrl, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", cookie: `gw_session=${cookie![1]}` }, redirect: "manual", body: new URLSearchParams({ consent: "allow" }) });
  const pqCode = new URL(pqConsent.headers.get("location")!).searchParams.get("code")!;
  const pqBasic = `Basic ${Buffer.from(`${pqClient.client_id}:${pqClient.client_secret}`).toString("base64")}`;
  const pqTok = (await (await fetch(`https://${DOMAIN}/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", authorization: pqBasic }, body: new URLSearchParams({ grant_type: "authorization_code", code: pqCode, redirect_uri: "https://rp.example/cb", code_verifier: verifier }) })).json()) as { id_token: string };
  assert.equal(alg(pqTok.id_token), "ML-DSA-44");
  assert.ok(await verifyMlDsaJwt(pqTok.id_token), "the ML-DSA-44 ID token verifies with the published key");

  const badReg = await fetch(`https://${DOMAIN}/oauth/register-client`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ redirect_uris: ["https://rp.example/cb"], id_token_signed_response_alg: "RS256" }) });
  assert.equal(badReg.status, 400, "an unsupported ID token algorithm is refused");
});
