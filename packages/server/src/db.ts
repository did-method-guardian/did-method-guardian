import type { Operation } from "@did-guardian/lib";
import type { Env } from "./env.js";

export interface LogRow {
  did: string;
  seq: number;
  prev: string;
  operation: string; // JSON
  created_at: string;
}

/** The full operation log for a DID, oldest first, parsed. `[]` means the DID has never been registered. */
export async function getLog(env: Env, did: string): Promise<Operation[]> {
  const result = await env.DB.prepare("SELECT operation FROM logs WHERE did = ? ORDER BY seq ASC").bind(did).all<{ operation: string }>();
  return result.results.map((row) => JSON.parse(row.operation) as Operation);
}

/** The account dashboard's own activity feed: each operation with the time this registrar accepted it. */
export async function getLogWithTimestamps(env: Env, did: string): Promise<Array<{ operation: Operation; acceptedAt: string }>> {
  const result = await env.DB.prepare("SELECT operation, created_at FROM logs WHERE did = ? ORDER BY seq ASC").bind(did).all<{ operation: string; created_at: string }>();
  return result.results.map((row) => ({ operation: JSON.parse(row.operation) as Operation, acceptedAt: row.created_at }));
}

/**
 * Appends one operation. `prev` is the operation hash the op's own
 * `prev` member names, or `""` for the first (a create has no `prev`
 * member). The unique index on (did, prev) makes this REQ-10-8's own
 * enforcement: a concurrent append naming the same (did, prev) fails
 * here with a constraint violation (caught and reported as a conflict),
 * never as two operations both landing.
 */
export async function appendOperation(env: Env, did: string, seq: number, prev: string, operation: Operation, createdAt: string): Promise<boolean> {
  try {
    await env.DB.prepare("INSERT INTO logs (did, seq, prev, operation, created_at) VALUES (?, ?, ?, ?, ?)")
      .bind(did, seq, prev, JSON.stringify(operation), createdAt)
      .run();
    return true;
  } catch (e) {
    if (e instanceof Error && /UNIQUE constraint failed/.test(e.message)) return false;
    throw e;
  }
}

export interface NameRow {
  domain: string;
  name: string;
  did: string;
  created_at: string;
}

export async function getNameEntry(env: Env, domain: string, name: string): Promise<NameRow | null> {
  const row = await env.DB.prepare("SELECT * FROM names WHERE domain = ? AND name = ?").bind(domain, name).first<NameRow>();
  return row ?? null;
}

/** The reverse lookup -- a did's own display name, e.g. for OIDC userinfo. */
export async function getNameEntryByDid(env: Env, did: string): Promise<NameRow | null> {
  const row = await env.DB.prepare("SELECT * FROM names WHERE did = ?").bind(did).first<NameRow>();
  return row ?? null;
}

/** REQ-10-12: a name, once used, is never used again. Returns false if the (domain, name) pair is already taken -- the caller's own race-free check, same pattern as appendOperation. */
export async function insertNameEntry(env: Env, domain: string, name: string, did: string, createdAt: string): Promise<boolean> {
  try {
    await env.DB.prepare("INSERT INTO names (domain, name, did, created_at) VALUES (?, ?, ?, ?)").bind(domain, name, did, createdAt).run();
    return true;
  } catch (e) {
    if (e instanceof Error && /UNIQUE constraint failed/.test(e.message)) return false;
    throw e;
  }
}

/** For the admin console -- every name registered on this domain, newest first. */
export async function listNames(env: Env, domain: string): Promise<NameRow[]> {
  const result = await env.DB.prepare("SELECT * FROM names WHERE domain = ? ORDER BY created_at DESC").bind(domain).all<NameRow>();
  return result.results;
}

export interface AdminRow {
  did: string;
  granted_by: string;
  created_at: string;
}

/** Delegated admin console access -- root always has it regardless of this table; this only widens who else does. */
export async function isAdmin(env: Env, did: string): Promise<boolean> {
  const row = await env.DB.prepare("SELECT 1 FROM admins WHERE did = ?").bind(did).first();
  return row !== null;
}

export async function listAdmins(env: Env): Promise<AdminRow[]> {
  const result = await env.DB.prepare("SELECT * FROM admins ORDER BY created_at DESC").all<AdminRow>();
  return result.results;
}

/** Returns false if `did` is already an admin -- the caller's own race-free check, same pattern as insertNameEntry. */
export async function grantAdmin(env: Env, did: string, grantedBy: string, createdAt: string): Promise<boolean> {
  try {
    await env.DB.prepare("INSERT INTO admins (did, granted_by, created_at) VALUES (?, ?, ?)").bind(did, grantedBy, createdAt).run();
    return true;
  } catch (e) {
    if (e instanceof Error && /UNIQUE constraint failed/.test(e.message)) return false;
    throw e;
  }
}

export async function revokeAdmin(env: Env, did: string): Promise<void> {
  await env.DB.prepare("DELETE FROM admins WHERE did = ?").bind(did).run();
}

export interface HeldKeyRow {
  did: string;
  public_key: string;
  private_key_enc: string;
  login_secret_hash: string | null;
  created_at: string;
  /** 0/1 (SQLite has no real boolean): set when `login_secret_hash` was just reissued by a guardian's own recovery, not chosen or requested by the ward itself -- the account dashboard prompts to replace it on sight, then clears this back to 0 the moment the ward does (setHeldKeyLoginSecretHash, below). */
  must_change_password: number;
}

/** Presence of a row is "this registrar holds a key for this identity" (REQ-10-13/REQ-10-14). */
export async function getHeldKey(env: Env, did: string): Promise<HeldKeyRow | null> {
  const row = await env.DB.prepare("SELECT * FROM held_keys WHERE did = ?").bind(did).first<HeldKeyRow>();
  return row ?? null;
}

/** `must_change_password` is never set on insert -- a freshly created identity's own first secret, however it was chosen, was never a leftover from a recovery -- so the schema's own default (0) always applies here. */
export async function insertHeldKey(env: Env, row: Omit<HeldKeyRow, "must_change_password">): Promise<void> {
  await env.DB.prepare("INSERT INTO held_keys (did, public_key, private_key_enc, login_secret_hash, created_at) VALUES (?, ?, ?, ?, ?)")
    .bind(row.did, row.public_key, row.private_key_enc, row.login_secret_hash, row.created_at)
    .run();
}

/** Every existing caller of this is the ward itself (or an operator) deliberately choosing or requesting this credential -- clears must_change_password unconditionally, superseding any pending recovery prompt. */
export async function setHeldKeyLoginSecretHash(env: Env, did: string, hash: string): Promise<void> {
  await env.DB.prepare("UPDATE held_keys SET login_secret_hash = ?, must_change_password = 0 WHERE did = ?").bind(hash, did).run();
}

/** Replaces a login secret hash with a stronger hash of the same secret, only if it is still `oldHash` (so a password set meanwhile is never overwritten). Leaves must_change_password as it is. */
export async function upgradeLoginSecretHash(env: Env, did: string, oldHash: string, newHash: string): Promise<void> {
  await env.DB.prepare("UPDATE held_keys SET login_secret_hash = ? WHERE did = ? AND login_secret_hash = ?").bind(newHash, did, oldHash).run();
}

/** Post-recovery login secret reissue (user-decided design, 2026-11-23): registrar.ts's own submitOperation calls this, never the ward, so must_change_password is set rather than cleared -- see HeldKeyRow's own comment. */
export async function setHeldKeyLoginSecretHashForRecovery(env: Env, did: string, hash: string): Promise<void> {
  await env.DB.prepare("UPDATE held_keys SET login_secret_hash = ?, must_change_password = 1 WHERE did = ?").bind(hash, did).run();
}

/**
 * R2-0.5 (re-wired, extended per thoward-59's review): a no-op if this
 * registrar holds no key for `did` at all (nothing to invalidate).
 * `NULL` is the same state a freshly-registered-but-password-unset
 * identity is already in -- verifyLogin (login.ts) already treats it
 * as "no password set," so this doesn't need its own new case there.
 * There is currently no self-service way for the identity to get a
 * fresh one back afterward except through a trusted OIDC client or an
 * operator-level reissue (/login-secret's own authenticatedAs check) --
 * a real, disclosed gap, not hidden. The one case this registrar closes
 * automatically is the guardian-approved recovery that caused this
 * invalidation in the first place (registrar.ts's own submitOperation,
 * right after this call): that path reissues a fresh secret itself,
 * since there every other credential-granting door genuinely is shut.
 */
export async function invalidateLoginSecretHash(env: Env, did: string): Promise<void> {
  await env.DB.prepare("UPDATE held_keys SET login_secret_hash = NULL WHERE did = ?").bind(did).run();
}

/** Take-custody: once the caller's own `update` op naming their supplied key is durable in the log, this registrar's held key for them is gone for good -- not merely marked unused. */
export async function deleteHeldKey(env: Env, did: string): Promise<void> {
  await env.DB.prepare("DELETE FROM held_keys WHERE did = ?").bind(did).run();
}

/**
 * Rotation/recovery: installs the key this registrar now holds for
 * `did`, keeping its existing login_secret_hash if a row is already
 * there. An UPSERT, not a plain UPDATE: submitOperation's own stale-key
 * cleanup (below) may have already deleted this row in the SAME accepted
 * operation, for the exact reason this call is about to replace it --
 * a plain UPDATE would then match zero rows and silently lose the new
 * key.
 */
export async function replaceHeldKey(env: Env, did: string, publicKey: string, privateKeyEnc: string): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO held_keys (did, public_key, private_key_enc, login_secret_hash, created_at) VALUES (?, ?, ?, NULL, ?) " +
      "ON CONFLICT(did) DO UPDATE SET public_key = excluded.public_key, private_key_enc = excluded.private_key_enc",
  )
    .bind(did, publicKey, privateKeyEnc, new Date().toISOString())
    .run();
}

export interface PendingRecoveryKeyRow {
  pending_id: string;
  ward_did: string;
  public_key: string;
  private_key_enc: string;
  created_at: string;
}

/** Item 3 (held-ward recovery): escrows the key profile.ts's own recoverHeldWard generated, until this pending item finalizes, expires, or is withdrawn. */
export async function insertPendingRecoveryKey(env: Env, row: PendingRecoveryKeyRow): Promise<void> {
  await env.DB.prepare("INSERT INTO pending_recovery_keys (pending_id, ward_did, public_key, private_key_enc, created_at) VALUES (?, ?, ?, ?, ?)")
    .bind(row.pending_id, row.ward_did, row.public_key, row.private_key_enc, row.created_at)
    .run();
}

export async function getPendingRecoveryKey(env: Env, pendingId: string): Promise<PendingRecoveryKeyRow | null> {
  const row = await env.DB.prepare("SELECT * FROM pending_recovery_keys WHERE pending_id = ?").bind(pendingId).first<PendingRecoveryKeyRow>();
  return row ?? null;
}

/** "At most one open registrar-generated recovery per ward" (item 3) -- recoverHeldWard checks this before starting a new one. */
export async function getPendingRecoveryKeyForWard(env: Env, wardDid: string): Promise<PendingRecoveryKeyRow | null> {
  const row = await env.DB.prepare("SELECT * FROM pending_recovery_keys WHERE ward_did = ?").bind(wardDid).first<PendingRecoveryKeyRow>();
  return row ?? null;
}

export async function deletePendingRecoveryKey(env: Env, pendingId: string): Promise<void> {
  await env.DB.prepare("DELETE FROM pending_recovery_keys WHERE pending_id = ?").bind(pendingId).run();
}

export interface PendingProofRow {
  id: string;
  did: string;
  operation: string; // JSON, without `proof`
  proofs: string; // JSON array of DataIntegrityProof
  created_at: string;
  expires_at: string;
}

export async function insertPendingProof(env: Env, row: PendingProofRow): Promise<void> {
  await env.DB.prepare("INSERT INTO pending_proofs (id, did, operation, proofs, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(row.id, row.did, row.operation, row.proofs, row.created_at, row.expires_at)
    .run();
}

export async function getPendingProof(env: Env, id: string): Promise<PendingProofRow | null> {
  const row = await env.DB.prepare("SELECT * FROM pending_proofs WHERE id = ?").bind(id).first<PendingProofRow>();
  return row ?? null;
}

/** Every signer adds only its own proof (handoff #9): an atomic JSON array append via SQLite's own json_insert, never a read-modify-write -- two signers submitting at nearly the same instant both land. */
export async function appendPendingProof(env: Env, id: string, proof: unknown): Promise<void> {
  await env.DB.prepare("UPDATE pending_proofs SET proofs = json_insert(proofs, '$[#]', json(?)) WHERE id = ?")
    .bind(JSON.stringify(proof), id)
    .run();
}

/** Every still-live proposal naming `did` -- the account dashboard's own "needs your signature" list, filtered further by the caller against the operation's own permitted signers. */
export async function listPendingProofsForDid(env: Env, did: string): Promise<PendingProofRow[]> {
  const result = await env.DB.prepare("SELECT * FROM pending_proofs WHERE did = ? ORDER BY created_at ASC").bind(did).all<PendingProofRow>();
  return result.results;
}

/** Every pending proposal on this registrar, regardless of did -- the daily expiry sweep's own candidate set. */
export async function listAllPendingProofs(env: Env): Promise<PendingProofRow[]> {
  const result = await env.DB.prepare("SELECT * FROM pending_proofs ORDER BY created_at ASC").all<PendingProofRow>();
  return result.results;
}

export async function deletePendingProof(env: Env, id: string): Promise<void> {
  await env.DB.prepare("DELETE FROM pending_proofs WHERE id = ?").bind(id).run();
}

export interface OidcClientRow {
  client_id: string;
  client_secret_hash: string; // a throwaway, never-issued random value for a public client (token_endpoint_auth_method = "none") -- the column predates dynamic registration and stays NOT NULL rather than forcing a disruptive table rebuild
  redirect_uris: string; // JSON array
  name: string;
  token_endpoint_auth_method: string; // "client_secret_basic" | "none"
  registration_access_token_hash: string | null; // RFC 7592 -- lets the registering party read back its own client later; null for a client inserted by hand (pre-dynamic-registration) rather than via /oauth/register-client
  created_at: string;
  /** 0/1 (SQLite has no real boolean). Whether this client may authenticate as a "trusted client acting on a ward's behalf" (clientAuth.ts) -- login-secret reissue, rotate, tombstone, relinquish, remove, adopt, take-custody. Always 0 for a dynamically self-registered client (insertOidcClient never mentions this column, so SQLite's own column default applies); settable only by a direct operator DB write, never through any endpoint. */
  trusted: number;
  /** The algorithm of this client's ID tokens. Access tokens are always ML-DSA-44. */
  id_token_signed_response_alg: "ML-DSA-44" | "ES256";
}

export async function getOidcClient(env: Env, clientId: string): Promise<OidcClientRow | null> {
  const row = await env.DB.prepare("SELECT * FROM oidc_clients WHERE client_id = ?").bind(clientId).first<OidcClientRow>();
  return row ?? null;
}

/** The admin console's own "OAuth Apps" list (adminPage.ts) -- every client ever registered on this registrar, newest first. Never projects out client_secret_hash/registration_access_token_hash; nothing calling this needs them. */
export async function listOidcClients(env: Env): Promise<Array<Omit<OidcClientRow, "client_secret_hash" | "registration_access_token_hash">>> {
  const result = await env.DB.prepare("SELECT client_id, redirect_uris, name, token_endpoint_auth_method, created_at FROM oidc_clients ORDER BY created_at DESC").all();
  return result.results as Array<Omit<OidcClientRow, "client_secret_hash" | "registration_access_token_hash">>;
}

/** Deletes a client and everything that references it (FK-ordered) -- the admin console's own "remove this app" action. oidc_revoked_jti is untouched: it keys on jti, not client_id, and a revoked token should stay revoked regardless of whether its issuing client still exists. */
export async function deleteOidcClient(env: Env, clientId: string): Promise<void> {
  await env.DB.prepare("DELETE FROM oidc_refresh_tokens WHERE client_id = ?").bind(clientId).run();
  await env.DB.prepare("DELETE FROM oidc_auth_codes WHERE client_id = ?").bind(clientId).run();
  await env.DB.prepare("DELETE FROM oidc_consents WHERE client_id = ?").bind(clientId).run();
  await env.DB.prepare("DELETE FROM oidc_clients WHERE client_id = ?").bind(clientId).run();
}

/** `trusted` is deliberately not a parameter here -- every insert through this function (only ever dynamic self-registration, oidc.ts) gets SQLite's own column default (0, untrusted). Marking a client trusted is only ever a direct operator DB write. */
export async function insertOidcClient(env: Env, row: Omit<OidcClientRow, "trusted">): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO oidc_clients (client_id, client_secret_hash, redirect_uris, name, token_endpoint_auth_method, registration_access_token_hash, created_at, id_token_signed_response_alg) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
  )
    .bind(
      row.client_id,
      row.client_secret_hash,
      row.redirect_uris,
      row.name,
      row.token_endpoint_auth_method,
      row.registration_access_token_hash,
      row.created_at,
      row.id_token_signed_response_alg,
    )
    .run();
}

export async function getOidcClientByRegistrationToken(env: Env, registrationAccessTokenHash: string): Promise<OidcClientRow | null> {
  const row = await env.DB.prepare("SELECT * FROM oidc_clients WHERE registration_access_token_hash = ?")
    .bind(registrationAccessTokenHash)
    .first<OidcClientRow>();
  return row ?? null;
}

export interface OidcConsentRow {
  ward_did: string;
  client_id: string;
  scope: string;
  granted_at: string;
}

export async function getOidcConsent(env: Env, wardDid: string, clientId: string): Promise<OidcConsentRow | null> {
  const row = await env.DB.prepare("SELECT * FROM oidc_consents WHERE ward_did = ? AND client_id = ?").bind(wardDid, clientId).first<OidcConsentRow>();
  return row ?? null;
}

export async function upsertOidcConsent(env: Env, row: OidcConsentRow): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO oidc_consents (ward_did, client_id, scope, granted_at) VALUES (?, ?, ?, ?) " +
      "ON CONFLICT(ward_did, client_id) DO UPDATE SET scope = excluded.scope, granted_at = excluded.granted_at",
  )
    .bind(row.ward_did, row.client_id, row.scope, row.granted_at)
    .run();
}

export interface OidcConsentWithClientName extends OidcConsentRow {
  client_name: string;
}

/** For the account dashboard's own "connected apps" section -- every app this identity has ever granted access to, newest first. */
export async function listOidcConsentsForWard(env: Env, wardDid: string): Promise<OidcConsentWithClientName[]> {
  const result = await env.DB.prepare(
    "SELECT c.ward_did, c.client_id, c.scope, c.granted_at, o.name AS client_name FROM oidc_consents c JOIN oidc_clients o ON o.client_id = c.client_id WHERE c.ward_did = ? ORDER BY c.granted_at DESC",
  )
    .bind(wardDid)
    .all<OidcConsentWithClientName>();
  return result.results;
}

export async function deleteOidcConsent(env: Env, wardDid: string, clientId: string): Promise<void> {
  await env.DB.prepare("DELETE FROM oidc_consents WHERE ward_did = ? AND client_id = ?").bind(wardDid, clientId).run();
}

/** Revoking access to an app has to actually revoke access, not just "stop remembering consent" -- kills every still-live refresh token this (ward, client) pair has outstanding, so a prior grant can't keep minting fresh access tokens after the consent record is gone. */
export async function revokeRefreshTokensForWardAndClient(env: Env, wardDid: string, clientId: string): Promise<void> {
  await env.DB.prepare("UPDATE oidc_refresh_tokens SET revoked = 1 WHERE ward_did = ? AND client_id = ?").bind(wardDid, clientId).run();
}

/** Deactivation ends login (registrar.ts's own submitOperation, on an accepted deactivate): every client this identity ever granted a refresh token to, not just one -- a deactivated identity must stop being able to mint fresh access tokens at all, regardless of which app asks. */
export async function revokeRefreshTokensForWard(env: Env, wardDid: string): Promise<void> {
  await env.DB.prepare("UPDATE oidc_refresh_tokens SET revoked = 1 WHERE ward_did = ?").bind(wardDid).run();
}

export interface AuthCodeRow {
  code: string;
  client_id: string;
  ward_did: string;
  redirect_uri: string;
  code_challenge: string | null;
  code_challenge_method: string | null;
  scope: string;
  nonce: string | null;
  expires_at: string;
  used: number;
  resource: string | null;
}

export async function insertAuthCode(env: Env, row: AuthCodeRow): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO oidc_auth_codes (code, client_id, ward_did, redirect_uri, code_challenge, code_challenge_method, scope, nonce, expires_at, used, resource) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
  )
    .bind(
      row.code,
      row.client_id,
      row.ward_did,
      row.redirect_uri,
      row.code_challenge,
      row.code_challenge_method,
      row.scope,
      row.nonce,
      row.expires_at,
      row.resource,
    )
    .run();
}

export async function consumeAuthCode(env: Env, code: string): Promise<AuthCodeRow | null> {
  const row = await env.DB.prepare("SELECT * FROM oidc_auth_codes WHERE code = ? AND used = 0").bind(code).first<AuthCodeRow>();
  if (!row) return null;
  if (new Date(row.expires_at).getTime() < Date.now()) return null;
  await env.DB.prepare("UPDATE oidc_auth_codes SET used = 1 WHERE code = ?").bind(code).run();
  return row;
}

export interface RefreshTokenRow {
  token_hash: string;
  client_id: string;
  ward_did: string;
  scope: string;
  family_id: string;
  created_at: string;
  expires_at: string;
  revoked: number;
  resource: string | null;
}

export async function insertRefreshToken(env: Env, row: RefreshTokenRow): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO oidc_refresh_tokens (token_hash, client_id, ward_did, scope, family_id, created_at, expires_at, revoked, resource) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)",
  )
    .bind(row.token_hash, row.client_id, row.ward_did, row.scope, row.family_id, row.created_at, row.expires_at, row.resource)
    .run();
}

export async function getRefreshToken(env: Env, tokenHash: string): Promise<RefreshTokenRow | null> {
  const row = await env.DB.prepare("SELECT * FROM oidc_refresh_tokens WHERE token_hash = ?").bind(tokenHash).first<RefreshTokenRow>();
  return row ?? null;
}

export async function revokeRefreshToken(env: Env, tokenHash: string): Promise<void> {
  await env.DB.prepare("UPDATE oidc_refresh_tokens SET revoked = 1 WHERE token_hash = ?").bind(tokenHash).run();
}

/** Reuse-detection response: an already-revoked refresh token being presented again means it was likely stolen -- revoke every token descended from the same original grant, not just the one reused. */
export async function revokeRefreshTokenFamily(env: Env, familyId: string): Promise<void> {
  await env.DB.prepare("UPDATE oidc_refresh_tokens SET revoked = 1 WHERE family_id = ?").bind(familyId).run();
}

export async function insertRevokedJti(env: Env, jti: string, revokedAt: string): Promise<void> {
  await env.DB.prepare("INSERT INTO oidc_revoked_jti (jti, revoked_at) VALUES (?, ?) ON CONFLICT(jti) DO NOTHING").bind(jti, revokedAt).run();
}

export async function isJtiRevoked(env: Env, jti: string): Promise<boolean> {
  const row = await env.DB.prepare("SELECT 1 FROM oidc_revoked_jti WHERE jti = ?").bind(jti).first();
  return row !== null;
}

export interface SigningKeyRow {
  alg: "ML-DSA-44" | "ES256";
  kid: string;
  public_key: string;
  private_key_enc: string;
}

export async function getSigningKey(env: Env, alg: SigningKeyRow["alg"]): Promise<SigningKeyRow | null> {
  const row = await env.DB.prepare("SELECT alg, kid, public_key, private_key_enc FROM oidc_signing_keys WHERE alg = ?").bind(alg).first<SigningKeyRow>();
  return row ?? null;
}

/** Inserts the key for its algorithm unless one exists already (two first requests can race); the caller re-reads the stored row. */
export async function insertSigningKey(env: Env, row: SigningKeyRow & { created_at: string }): Promise<void> {
  await env.DB.prepare("INSERT OR IGNORE INTO oidc_signing_keys (alg, kid, public_key, private_key_enc, created_at) VALUES (?, ?, ?, ?, ?)")
    .bind(row.alg, row.kid, row.public_key, row.private_key_enc, row.created_at)
    .run();
}

export async function insertLoginSession(env: Env, sessionId: string, wardDid: string, createdAt: string, expiresAt: string): Promise<void> {
  await env.DB.prepare("INSERT INTO login_sessions (session_id, ward_did, created_at, expires_at) VALUES (?, ?, ?, ?)")
    .bind(sessionId, wardDid, createdAt, expiresAt)
    .run();
}

export async function getLoginSession(env: Env, sessionId: string): Promise<{ ward_did: string; expires_at: string } | null> {
  const row = await env.DB.prepare("SELECT ward_did, expires_at FROM login_sessions WHERE session_id = ?").bind(sessionId).first<{ ward_did: string; expires_at: string }>();
  return row ?? null;
}

/** Logout (login.ts's own endSession) -- a no-op if the session was already gone (expired, or already logged out elsewhere). */
export async function deleteLoginSession(env: Env, sessionId: string): Promise<void> {
  await env.DB.prepare("DELETE FROM login_sessions WHERE session_id = ?").bind(sessionId).run();
}

/**
 * R2-0.5 (round-2 audit): every session for one ward, not just one by
 * id -- called from registrar.ts's submitOperation whenever an
 * `update` is accepted, regardless of who signed it or which path
 * produced it (self-service /rotate, take-custody, a guardian's own
 * CLI-signed recovery submitted directly, or the generic multi-signer
 * proposal flow). A key rotation and a login session are unrelated
 * credentials here (login_secret, not the operational key, is what a
 * session actually proves) -- without this, whoever holds a ward's old
 * login_secret keeps a working session through a rotation that was
 * specifically meant to recover from exactly that kind of compromise.
 *
 * Audit r3 (F7/dead-code review): this function itself survived, but
 * nothing called it any more -- the Step 5 server rewrite carried the
 * helper over without its own caller. Re-wired below.
 */
export async function deleteAllLoginSessionsForWard(env: Env, wardDid: string): Promise<void> {
  await env.DB.prepare("DELETE FROM login_sessions WHERE ward_did = ?").bind(wardDid).run();
}

export interface EmailForwardingRow {
  did: string;
  forward_to: string;
  verified: number;
  verification_token: string | null;
  created_at: string;
}

export async function upsertEmailForwarding(env: Env, row: Omit<EmailForwardingRow, "verified"> & { verified?: number }): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO email_forwarding (did, forward_to, verified, verification_token, created_at) VALUES (?, ?, 0, ?, ?) " +
      "ON CONFLICT(did) DO UPDATE SET forward_to = excluded.forward_to, verified = 0, verification_token = excluded.verification_token, created_at = excluded.created_at",
  )
    .bind(row.did, row.forward_to, row.verification_token, row.created_at)
    .run();
}

export async function getEmailForwardingByToken(env: Env, token: string): Promise<EmailForwardingRow | null> {
  const row = await env.DB.prepare("SELECT * FROM email_forwarding WHERE verification_token = ?").bind(token).first<EmailForwardingRow>();
  return row ?? null;
}

export async function markEmailForwardingVerified(env: Env, did: string): Promise<void> {
  await env.DB.prepare("UPDATE email_forwarding SET verified = 1, verification_token = NULL WHERE did = ?").bind(did).run();
}

export async function getVerifiedForwardingByDid(env: Env, did: string): Promise<EmailForwardingRow | null> {
  const row = await env.DB.prepare("SELECT * FROM email_forwarding WHERE did = ? AND verified = 1").bind(did).first<EmailForwardingRow>();
  return row ?? null;
}

export interface PinRow {
  did: string;
  anchor: string;
  version: string;
}

/** REQ-10-15/REQ-11-3: the anchor and version this registrar last recorded for `did`, from any earlier fetch. */
export async function getPin(env: Env, did: string): Promise<PinRow | null> {
  const row = await env.DB.prepare("SELECT * FROM pins WHERE did = ?").bind(did).first<PinRow>();
  return row ?? null;
}

export async function setPin(env: Env, did: string, anchor: string, version: string): Promise<void> {
  await env.DB.prepare("INSERT INTO pins (did, anchor, version) VALUES (?, ?, ?) ON CONFLICT(did) DO UPDATE SET anchor = excluded.anchor, version = excluded.version")
    .bind(did, anchor, version)
    .run();
}

