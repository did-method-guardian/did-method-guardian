import { anchorOf, checkMutuality, parseDid, parseGuardianDid, verifyLog, type CreateOp, type Did } from "@did-guardian/lib";
import type { Env } from "./env.js";
import { safeFormData } from "./http.js";
import { makeResolveLog } from "./logResolver.js";
import {
  getOidcClient,
  getSigningKey,
  insertSigningKey,
  insertAuthCode,
  consumeAuthCode,
  getHeldKey,
  getNameEntryByDid,
  getLog,
  insertOidcClient,
  getOidcConsent,
  upsertOidcConsent,
  insertRefreshToken,
  getRefreshToken,
  revokeRefreshToken,
  revokeRefreshTokenFamily,
  insertRevokedJti,
  isJtiRevoked,
  getVerifiedForwardingByDid,
  type OidcClientRow,
} from "./db.js";
import { constantTimeEqual, encryptSecret, decryptSecret, oidcKeyContext, randomSecret, hashSecret } from "./secretBox.js";
import { generateSigningKey, importSigningKeypair, importVerifyJwk, signJwt, verifyJwt, verifyPkce, decodeJwtUnsafe, type JwtAlg, type JwtVerifyKey, type SigningKeypair } from "./jwt.js";
import { verifyLogin, createLoginSession, resolveSession, readCookie, normalizeLoginIdentifier, isDeactivated } from "./login.js";
import { html, escapeHtml, authPageShell } from "./htmlPage.js";

const SESSION_COOKIE = "gw_session";
const AUTH_CODE_TTL_MS = 1000 * 60 * 5; // 5 minutes

/**
 * F5 (audit, MEDIUM): every grant handler used to check the client
 * secret only `if (clientSecret)` was actually supplied, silently
 * skipping the check (not failing) for a confidential client that
 * omitted it -- the three token-endpoint grants (authorization_code,
 * refresh_token, token-exchange) all had the identical gap. A public
 * client (`token_endpoint_auth_method === "none"`, dynamic
 * registration's own default) genuinely has no real secret -- its
 * stored hash is a throwaway value never issued to it -- so it's
 * still exempt; every other client MUST supply a correct one.
 */
export async function requireClientAuth(client: OidcClientRow, clientSecret: string | undefined): Promise<boolean> {
  if (client.token_endpoint_auth_method === "none") return true;
  if (!clientSecret) return false;
  return constantTimeEqual(await hashSecret(clientSecret), client.client_secret_hash);
}
const ID_TOKEN_TTL_S = 60 * 60; // 1 hour
const REFRESH_TOKEN_TTL_MS = 1000 * 60 * 60 * 24 * 30; // 30 days

/** Whether this registrar offers ES256 ID tokens (OIDC_ES256, default enabled). */
function es256Enabled(env: Env): boolean {
  return env.OIDC_ES256 !== "disabled";
}

/** The ID token algorithms this registrar offers, preferred first. */
function idTokenAlgs(env: Env): JwtAlg[] {
  return es256Enabled(env) ? ["ML-DSA-44", "ES256"] : ["ML-DSA-44"];
}

/** The algorithm of a client's ID tokens: its registered choice, or ML-DSA-44 if that choice is ES256 and ES256 is disabled. */
function idTokenAlgFor(env: Env, client: { id_token_signed_response_alg?: string } | null): JwtAlg {
  return client?.id_token_signed_response_alg === "ES256" && es256Enabled(env) ? "ES256" : "ML-DSA-44";
}

/** This registrar's signing key for `alg`, generated and stored on first use. */
async function getOrCreateSigningKeypair(env: Env, alg: JwtAlg): Promise<SigningKeypair> {
  let row = await getSigningKey(env, alg);
  if (!row) {
    const key = await generateSigningKey(alg);
    await insertSigningKey(env, {
      alg,
      kid: randomSecret().slice(0, 16),
      public_key: key.publicKey,
      private_key_enc: await encryptSecret(key.privateKey, env.KEY_ENCRYPTION_KEY, oidcKeyContext(alg, key.publicKey)),
      created_at: new Date().toISOString(),
    });
    row = await getSigningKey(env, alg);
    if (!row) throw new Error(`could not store the ${alg} signing key`);
  }
  const privateKey = await decryptSecret(row.private_key_enc, env.KEY_ENCRYPTION_KEY, oidcKeyContext(alg, row.public_key));
  return importSigningKeypair(alg, row.public_key, privateKey, row.kid);
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });
}
function err(message: string, status: number): Response {
  return json({ error: message }, status);
}

/**
 * This is one of the few pages in the whole registrar a real end user
 * actually looks at directly (everything else here is JSON, consumed by a
 * relying party's own code, or the voting UI in votingPage.ts) -- same
 * authPageShell/signin-hero treatment votingPage.ts's own /guardian-login
 * uses, not a separate, bare-HTML page with no visual continuity from
 * whatever relying-party page sent someone here (confirmed live this read
 * as a broken/wrong page, not a real step in the same flow, before this).
 */
function loginForm(action: string, hidden: Record<string, string>, opts: { nameValue?: string; error?: string } = {}): string {
  const hiddenInputs = Object.entries(hidden)
    .map(([k, v]) => `<input type="hidden" name="${k}" value="${escapeHtml(v)}">`)
    .join("\n");
  return authPageShell(
    "Sign in",
    `
    <section class="signin-hero">
      <div class="signin-grid">
        <div class="signin-copy">
          <h1>Sign in with your <span class="hl">Guardian ID</span></h1>
          <p>Your name alone (e.g. "alice") or your full id (e.g. "alice@acme.com") both work -- the domain part is ignored here if you include it. Plus the login secret you were shown once when it was created.</p>
        </div>
        <div class="signin-card">
          ${opts.error ? `<p class="error"><i class="ph ph-warning-circle"></i> ${escapeHtml(opts.error)}</p>` : ""}
          <form method="post" action="${escapeHtml(action)}">
            ${hiddenInputs}
            <label>Name <input name="name" value="${escapeHtml(opts.nameValue ?? "")}" autocomplete="username" autofocus required></label>
            <label>Login secret <small>(shown once, at creation)</small></label>
            <div class="field-eye">
              <input id="login-secret-field" name="login_secret" type="password" autocomplete="current-password" required>
              <button type="button" aria-label="Show login secret" onclick="var f=document.getElementById('login-secret-field'); var show=f.type==='password'; f.type=show?'text':'password'; this.querySelector('i').className=show?'ph ph-eye-slash':'ph ph-eye';"><i class="ph ph-eye"></i></button>
            </div>
            <button type="submit">Sign in</button>
          </form>
          <p style="text-align:center; margin-top: 1rem;"><a href="/register?return_to=${encodeURIComponent(action)}">Don't have an account? Create one</a></p>
        </div>
      </div>
    </section>
  `,
  );
}

/** Previously-granted scope already covers a newly requested one iff every requested token is already present -- a returning user is only re-asked when the requested scope actually grows, the same posture every major OAuth provider already takes. */
function scopeSatisfied(granted: string, requested: string): boolean {
  const grantedSet = new Set(granted.split(/\s+/).filter(Boolean));
  return requested.split(/\s+/).filter(Boolean).every((s) => grantedSet.has(s));
}

/** The "App X wants access -- Allow/Deny" step handleAuthorize previously skipped entirely. POSTs back to the same /authorize URL (same query string) with just a consent decision -- the session cookie set when this page was rendered is what lets that follow-up POST resolve the ward without asking for credentials again. Same authPageShell/signin-hero treatment as loginForm above -- the whole /authorize flow stays visually one piece, not login-styled-then-consent-bare. */
function consentPage(action: string, clientName: string, scope: string): string {
  const scopeLabels: Record<string, string> = {
    openid: "Your Guardian identity",
    profile: "Your basic profile info (name)",
    email: "Your verified email address",
    "create:managed-identity": "Create new identities with you as their real, signed guardian",
  };
  const items = scope
    .split(/\s+/)
    .filter(Boolean)
    .map((s) => `<li>${escapeHtml(scopeLabels[s] ?? s)}</li>`)
    .join("");
  return authPageShell(
    "Allow access?",
    `
    <section class="signin-hero">
      <div class="signin-grid">
        <div class="signin-copy">
          <h1>${escapeHtml(clientName)} wants access to:</h1>
        </div>
        <div class="signin-card">
          <ul class="signers">${items}</ul>
          <form method="post" action="${escapeHtml(action)}">
            <input type="hidden" name="consent" value="allow">
            <button type="submit">Allow</button>
          </form>
          <form method="post" action="${escapeHtml(action)}">
            <input type="hidden" name="consent" value="deny">
            <button type="submit" class="neutral">Deny</button>
          </form>
        </div>
      </div>
    </section>
  `,
  );
}

export async function handleOidcRequest(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);

  if (url.pathname === "/.well-known/openid-configuration" && request.method === "GET") {
    const base = `https://${env.REGISTRAR_DOMAIN}`;
    return json({
      issuer: base,
      authorization_endpoint: `${base}/authorize`,
      token_endpoint: `${base}/token`,
      userinfo_endpoint: `${base}/userinfo`,
      jwks_uri: `${base}/.well-known/jwks.json`,
      revocation_endpoint: `${base}/revoke`,
      registration_endpoint: `${base}/oauth/register-client`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: idTokenAlgs(env),
      code_challenge_methods_supported: ["S256"],
      scopes_supported: ["openid", "email", "create:managed-identity"],
      token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
    });
  }

  // RFC 9728 Protected Resource Metadata (registrar API spec §12): this
  // registrar is both its own authorization server and, for endpoints like
  // /userinfo, a protected resource in its own right -- the shape an
  // MCP-style client expects when it discovers this domain as a resource
  // and needs to find out who issues tokens for it.
  if (url.pathname === "/.well-known/oauth-protected-resource" && request.method === "GET") {
    const base = `https://${env.REGISTRAR_DOMAIN}`;
    return json({
      resource: base,
      authorization_servers: [base],
      bearer_methods_supported: ["header"],
      scopes_supported: ["openid", "email", "create:managed-identity"],
    });
  }

  if (url.pathname === "/.well-known/jwks.json" && request.method === "GET") {
    const keys = await Promise.all(idTokenAlgs(env).map(async (alg) => (await getOrCreateSigningKeypair(env, alg)).publicKeyJwk));
    return json({ keys });
  }

  if (url.pathname === "/oauth/register-client" && request.method === "POST") {
    return handleRegisterClient(request, env);
  }

  if (url.pathname.startsWith("/oauth/register-client/") && request.method === "GET") {
    return handleReadClientRegistration(request, env, url.pathname.slice("/oauth/register-client/".length));
  }

  if (url.pathname === "/authorize") {
    return handleAuthorize(request, env, url);
  }

  if (url.pathname === "/token" && request.method === "POST") {
    return handleToken(request, env);
  }

  if (url.pathname === "/userinfo" && request.method === "GET") {
    return handleUserinfo(request, env);
  }

  if (url.pathname === "/revoke" && request.method === "POST") {
    return handleRevoke(request, env);
  }

  return err("not found", 404);
}

/**
 * POST /oauth/register-client -- RFC 7591 Dynamic Client Registration.
 * Open, unauthenticated self-service, the same posture every other
 * registration endpoint this registrar exposes already has (/register,
 * .../propose, etc.) -- no new gate invented for OAuth clients specifically.
 * A public client (token_endpoint_auth_method: "none") still gets a
 * client_secret_hash row (a random value it's never given, since the
 * column predates dynamic registration and stays NOT NULL) -- handleToken's
 * own client_secret check is already conditional on the client actually
 * supplying one, so a public client simply never triggers it.
 */
export interface RegisteredOidcClient {
  client_id: string;
  client_id_issued_at: number;
  redirect_uris: string[];
  client_name: string;
  token_endpoint_auth_method: string;
  id_token_signed_response_alg: JwtAlg;
  client_secret?: string;
  registration_access_token: string;
  registration_client_uri: string;
}

/**
 * The actual client-creation logic, shared by the RFC 7591 HTTP endpoint
 * below and the admin console's own "add an app" form (adminPage.ts) --
 * one code path, never duplicated, same discipline as registerWard being
 * the one place a ward is ever created. Takes already-validated inputs;
 * callers own their own validation (HTTP body shape vs. form fields look
 * different enough that sharing a validator wasn't worth it, but the
 * actual secret-generation and DB-write logic is identical either way).
 */
export async function registerOidcClient(
  env: Env,
  redirectUris: string[],
  clientName: string,
  authMethod: "none" | "client_secret_basic",
  idTokenAlg: JwtAlg = es256Enabled(env) ? "ES256" : "ML-DSA-44",
): Promise<RegisteredOidcClient> {
  const clientId = randomSecret();
  const clientSecret = randomSecret(); // public clients still get a never-issued placeholder, see header comment
  const registrationAccessToken = randomSecret();
  const now = new Date().toISOString();

  await insertOidcClient(env, {
    client_id: clientId,
    client_secret_hash: await hashSecret(clientSecret),
    redirect_uris: JSON.stringify(redirectUris),
    name: clientName,
    token_endpoint_auth_method: authMethod,
    registration_access_token_hash: await hashSecret(registrationAccessToken),
    created_at: now,
    id_token_signed_response_alg: idTokenAlg,
  });

  const response: RegisteredOidcClient = {
    client_id: clientId,
    client_id_issued_at: Math.floor(Date.parse(now) / 1000),
    redirect_uris: redirectUris,
    client_name: clientName,
    token_endpoint_auth_method: authMethod,
    id_token_signed_response_alg: idTokenAlg,
    registration_access_token: registrationAccessToken,
    registration_client_uri: `https://${env.REGISTRAR_DOMAIN}/oauth/register-client/${clientId}`,
  };
  if (authMethod !== "none") response.client_secret = clientSecret;
  return response;
}

async function handleRegisterClient(request: Request, env: Env): Promise<Response> {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return err("request body must be JSON", 400);
  }
  const b = body as { redirect_uris?: unknown; client_name?: unknown; token_endpoint_auth_method?: unknown; id_token_signed_response_alg?: unknown };
  if (!Array.isArray(b.redirect_uris) || b.redirect_uris.length === 0 || !b.redirect_uris.every((u) => typeof u === "string")) {
    return err("redirect_uris must be a non-empty array of strings", 400);
  }
  const authMethod = b.token_endpoint_auth_method === "none" ? "none" : "client_secret_basic";
  const clientName = typeof b.client_name === "string" ? b.client_name : "unnamed client";

  let idTokenAlg: JwtAlg | undefined;
  if (b.id_token_signed_response_alg !== undefined) {
    if (typeof b.id_token_signed_response_alg !== "string" || !idTokenAlgs(env).includes(b.id_token_signed_response_alg as JwtAlg)) {
      return json({ error: "invalid_client_metadata", error_description: `id_token_signed_response_alg must be one of ${idTokenAlgs(env).join(", ")}` }, 400);
    }
    idTokenAlg = b.id_token_signed_response_alg as JwtAlg;
  }

  const response = await registerOidcClient(env, b.redirect_uris as string[], clientName, authMethod, idTokenAlg);
  return json(response, 201);
}

/**
 * GET /oauth/register-client/<client_id> -- RFC 7592's read operation only
 * (v1 scope; update/delete deferred). Authenticated by the
 * registration_access_token issued at registration time, exactly the same
 * trust model this registrar's other one-time-shown secrets already use
 * (a ward's own login_secret, a pending-op signer's own email token).
 */
async function handleReadClientRegistration(request: Request, env: Env, clientId: string): Promise<Response> {
  const auth = request.headers.get("authorization") ?? "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
  if (!token) return err("missing registration access token", 401);

  const client = await getOidcClient(env, clientId);
  if (!client || !client.registration_access_token_hash || !constantTimeEqual(client.registration_access_token_hash, await hashSecret(token))) {
    return err("invalid client_id or registration access token", 401);
  }

  return json({
    client_id: client.client_id,
    client_id_issued_at: Math.floor(Date.parse(client.created_at) / 1000),
    redirect_uris: JSON.parse(client.redirect_uris),
    client_name: client.name,
    token_endpoint_auth_method: client.token_endpoint_auth_method,
    id_token_signed_response_alg: client.id_token_signed_response_alg,
    registration_client_uri: `https://${env.REGISTRAR_DOMAIN}/oauth/register-client/${client.client_id}`,
  });
}

async function handleAuthorize(request: Request, env: Env, url: URL): Promise<Response> {
  const params = url.searchParams;
  const clientId = params.get("client_id") ?? "";
  const redirectUri = params.get("redirect_uri") ?? "";
  const client = await getOidcClient(env, clientId);
  if (!client) return err("unknown client_id", 400);
  const allowedRedirects: string[] = JSON.parse(client.redirect_uris);
  if (!allowedRedirects.includes(redirectUri)) return err("redirect_uri not registered for this client", 400);
  if (params.get("response_type") !== "code") return err("only response_type=code is supported", 400);

  const codeChallenge = params.get("code_challenge");
  const codeChallengeMethod = params.get("code_challenge_method");
  // PKCE mandatory for every client, confidential or public -- the OAuth
  // 2.1 baseline, tightened from v1's own "PKCE only if the client happened
  // to send one" (meaning a client that omitted it skipped PKCE entirely).
  if (!codeChallenge) return err("code_challenge is required (PKCE is mandatory)", 400);
  if (codeChallengeMethod !== "S256") return err("code_challenge_method must be S256", 400);
  const state = params.get("state") ?? "";
  const scope = params.get("scope") ?? "openid";
  const nonce = params.get("nonce");
  const resourceParam = params.get("resource");
  if (resourceParam && !isValidResourceIndicator(resourceParam)) {
    return err("resource must be an absolute URI with no fragment (RFC 8707)", 400);
  }

  let wardDid: string | null = null;
  let consentDecision: "allow" | "deny" | null = null;

  if (request.method === "POST") {
    const form = await safeFormData(request);
    if (form.has("consent")) {
      // This POST is a consent decision, not a login attempt -- the ward
      // was already established by the login (or existing session) that
      // rendered the consent page in the first place, and its session
      // cookie is what resolves them here with no credentials re-asked.
      const sessionId = readCookie(request, SESSION_COOKIE);
      wardDid = sessionId ? await resolveSession(env, sessionId) : null;
      if (!wardDid) return err("session expired -- please start over", 400);
      consentDecision = form.get("consent") === "allow" ? "allow" : "deny";
    } else {
      const submittedName = String(form.get("name") ?? "");
      wardDid = await verifyLogin(env, submittedName, String(form.get("login_secret") ?? ""));
      if (!wardDid) {
        return html(loginForm(url.pathname + url.search, {}, { nameValue: submittedName, error: "Invalid name or login secret." }), 401);
      }
    }
  } else {
    const sessionId = readCookie(request, SESSION_COOKIE);
    if (sessionId) wardDid = await resolveSession(env, sessionId);
    const loginHint = params.get("login_hint");
    // A relying party naming a specific identity via login_hint takes
    // precedence over whatever session this browser already happens to
    // have -- confirmed live this was a real bug, not theoretical: a
    // stale session from an earlier login silently signed someone in as
    // the wrong identity here, which the relying party's own identity-
    // mismatch check then (correctly) caught and refused, with no way on
    // this end to tell what had actually happened. Don't silently reuse a
    // session that doesn't match what was actually asked for -- fall
    // through to a real login prompt instead, same as having no session
    // at all (votingPage.ts's own handleLogout, POST /guardian-logout, is
    // the other half of actually being able to fix this without clearing
    // cookies by hand).
    if (wardDid && loginHint) {
      const { name } = parseDid(wardDid as Did);
      if (normalizeLoginIdentifier(env, loginHint) !== (name ?? "")) wardDid = null;
    }
    if (!wardDid) {
      // login_hint (standard OIDC authentication request parameter) --
      // a relying party that already parsed "name@domain" on its own
      // login page can pass just the name along, so this form's own
      // name field starts pre-filled instead of asking the person to
      // type the same thing again in a different shape (confirmed live
      // this was a real point of confusion: this registrar's own name
      // field never wants the domain part, but a relying party's own
      // login page usually does).
      return html(loginForm(`${url.pathname}${url.search}`, {}, { nameValue: loginHint ?? "" }));
    }
  }

  // Item 1 (how-to review follow-up): a deactivated identity must never
  // reach a consent decision or an auth code, whether it got here via a
  // fresh login_secret (verifyLogin already refuses this, but checked
  // again here so this doesn't rely on that alone) or a session/consent
  // cookie issued before it was deactivated.
  if (await isDeactivated(env, wardDid as Did)) {
    return err("this identity has been deactivated", 403);
  }

  if (consentDecision === "deny") {
    const redirect = new URL(redirectUri);
    redirect.searchParams.set("error", "access_denied");
    if (state) redirect.searchParams.set("state", state);
    return new Response(null, { status: 302, headers: { location: redirect.toString() } });
  }

  if (consentDecision === "allow") {
    await upsertOidcConsent(env, { ward_did: wardDid, client_id: clientId, scope, granted_at: new Date().toISOString() });
  } else {
    // No explicit decision yet this request -- check whether a prior visit
    // already granted (at least) this scope before asking again.
    const existing = await getOidcConsent(env, wardDid, clientId);
    if (!existing || !scopeSatisfied(existing.scope, scope)) {
      // Ensure the session is set even on a fresh login, so the consent
      // page's own follow-up POST (just `consent=allow|deny`, no
      // credentials) can resolve the ward via cookie alone.
      const sessionId = await createLoginSession(env, wardDid);
      return html(consentPage(url.pathname + url.search, client.name, scope), 200, {
        "set-cookie": `${SESSION_COOKIE}=${sessionId}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`,
      });
    }
  }

  const code = randomSecret();
  const expiresAt = new Date(Date.now() + AUTH_CODE_TTL_MS).toISOString();
  await insertAuthCode(env, {
    code,
    client_id: clientId,
    ward_did: wardDid,
    redirect_uri: redirectUri,
    code_challenge: codeChallenge,
    code_challenge_method: codeChallengeMethod,
    scope,
    nonce,
    expires_at: expiresAt,
    used: 0,
    resource: resourceParam,
  });

  const sessionId = await createLoginSession(env, wardDid);
  const redirect = new URL(redirectUri);
  redirect.searchParams.set("code", code);
  if (state) redirect.searchParams.set("state", state);

  return new Response(null, {
    status: 302,
    headers: {
      location: redirect.toString(),
      "set-cookie": `${SESSION_COOKIE}=${sessionId}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`,
    },
  });
}

/**
 * RFC 8707 Resource Indicators: an absolute URI, no fragment component
 * (RFC 8707 §2's own requirement -- a resource identifies a server, not a
 * location within one). Deliberately not also requiring https: a resource
 * server on a private network during development is still a valid target.
 */
function isValidResourceIndicator(value: string): boolean {
  try {
    const u = new URL(value);
    return u.hash === "";
  } catch {
    return false;
  }
}

/**
 * The `email` claim's own value is this ward's canonical `name@domain` --
 * never the forwarding address it happens to point mail at. Those are two
 * different facts: the forwarding address is where mail FOR this identity
 * currently lands (an arbitrary third-party mailbox, changeable any time,
 * never itself a second identity), while `email` in OIDC is supposed to
 * assert something about WHO the user IS. A real relying party can and
 * does check this: a caller that passed `login_hint=troy@guardianspec.org`
 * and got back `email: thoward37@gmail.com` (confirmed live, Tailscale's
 * own identity-mismatch error) reasonably concludes the wrong person came
 * back, not realizing forwarding and identity were ever separate concepts
 * here. `email_verified: true` reflects that this ward has confirmed,
 * working forwarding configured -- proof the identity is reachable by
 * mail at all -- not that the asserted address is itself a separately-
 * verified mailbox. No claim at all when forwarding isn't set up.
 *
 * The bare-domain root uses "_" as its own addressable local part
 * (email.ts's own convention, the same reserved value login already
 * uses) once it has forwarding configured -- root is no longer
 * structurally email-less; it just has no *name*-shaped local part,
 * which is a different thing. Confirmed live this mattered in practice,
 * not just for completeness: giving root a verified email address
 * (packages/server/src/email.ts) still produced no `email` claim here
 * until this matched that same "_" convention instead of suppressing
 * the claim outright for any DID with no name segment.
 *
 * Also a real privacy improvement, not just a correctness one: a ward's
 * actual forwarding destination is wherever they personally chose to
 * route their mail, which is nobody's business but theirs and this
 * registrar's own notification system -- a third-party relying party
 * asking for the `email` scope should learn the Guardian ID being signed
 * in with, never leak where that identity's mail happens to land today.
 */
async function emailClaims(env: Env, wardDid: Did, scope: string[]): Promise<{ email?: string; email_verified?: true }> {
  if (!scope.includes("email")) return {};
  const forwarding = await getVerifiedForwardingByDid(env, wardDid);
  if (!forwarding) return {};
  const { name } = parseDid(wardDid);
  return { email: `${name ?? "_"}@${env.REGISTRAR_DOMAIN}`, email_verified: true };
}

/**
 * Every access/id token gets its own jti -- the only way to revoke an
 * otherwise-stateless JWT before its own natural expiry (RFC 7009, via
 * POST /revoke -> oidc_revoked_jti, checked in handleUserinfo). `resource`
 * (RFC 8707), when the client named one at /authorize or refresh time,
 * replaces the OAuth client's own id as `aud` -- an MCP-style resource
 * server expects its own URI there, not the identity of whatever app
 * mediated the login.
 */
async function issueTokenPair(
  env: Env,
  wardDid: string,
  clientId: string,
  nonce: string | null | undefined,
  scope: string,
  resource?: string | null,
): Promise<{ idToken: string; accessToken: string }> {
  const accessKeypair = await getOrCreateSigningKeypair(env, "ML-DSA-44");
  const idKeypair = await getOrCreateSigningKeypair(env, idTokenAlgFor(env, await getOidcClient(env, clientId)));
  const now = Math.floor(Date.now() / 1000);
  const aud = resource ?? clientId;
  // Duplicated directly into the id_token, not only reachable via a
  // separate /userinfo call -- plenty of relying parties, simpler
  // "generic OIDC" integrations especially, only ever decode the id_token
  // and never make that second round trip. Same emailClaims helper
  // handleUserinfo uses below, not duplicated logic.
  const email = await emailClaims(env, wardDid as Did, scope.split(/\s+/).filter(Boolean));
  const idToken = await signJwt(
    { iss: `https://${env.REGISTRAR_DOMAIN}`, sub: wardDid, aud, iat: now, exp: now + ID_TOKEN_TTL_S, nonce: nonce ?? undefined, jti: randomSecret(), ...email },
    idKeypair,
  );
  // scope travels with the access token itself (not just the one-time auth
  // code/refresh-token row) so handleUserinfo can gate which claims it
  // returns without a second DB lookup.
  const accessToken = await signJwt(
    { iss: `https://${env.REGISTRAR_DOMAIN}`, sub: wardDid, aud, iat: now, exp: now + ID_TOKEN_TTL_S, typ: "access", scope, jti: randomSecret() },
    accessKeypair,
  );
  return { idToken, accessToken };
}

/**
 * Delegation-chain token (RFC 8693 token exchange, registrar API spec's
 * own §10) -- `sub` is the identity being acted *as* (the target), `act`
 * names who's *actually* doing the acting (the caller, already proven by
 * their own subject_token) -- the emerging OpenID on-behalf-of shape, not
 * a one-off: anything already building against RFC 8693's own `act` claim
 * recognizes this unmodified. No id_token -- this isn't a fresh
 * authentication event, just a scoped delegation of an already-
 * authenticated caller's own, separately-proven authority.
 */
async function issueDelegatedAccessToken(env: Env, targetDid: string, actorDid: string, clientId: string, scope: string): Promise<string> {
  const keypair = await getOrCreateSigningKeypair(env, "ML-DSA-44");
  const now = Math.floor(Date.now() / 1000);
  return signJwt(
    {
      iss: `https://${env.REGISTRAR_DOMAIN}`,
      sub: targetDid,
      aud: clientId,
      iat: now,
      exp: now + ID_TOKEN_TTL_S,
      typ: "access",
      scope,
      act: { sub: actorDid },
      jti: randomSecret(),
    },
    keypair,
  );
}

/** Issues a fresh refresh token, same family as `familyId` if given (rotation) or a new family (first issuance) -- stored hashed, same pattern login_secret_hash already uses. `resource` (RFC 8707) is carried forward so a later refresh keeps scoping new tokens to the same resource server unless the client explicitly asks to narrow it. */
async function issueRefreshToken(
  env: Env,
  clientId: string,
  wardDid: string,
  scope: string,
  resource: string | null,
  familyId?: string,
): Promise<string> {
  const token = randomSecret();
  const now = new Date();
  await insertRefreshToken(env, {
    token_hash: await hashSecret(token),
    client_id: clientId,
    ward_did: wardDid,
    scope,
    family_id: familyId ?? randomSecret(),
    created_at: now.toISOString(),
    expires_at: new Date(now.getTime() + REFRESH_TOKEN_TTL_MS).toISOString(),
    revoked: 0,
    resource,
  });
  return token;
}

/** client_secret_basic (RFC 6749 §2.3.1, the Authorization header) or client_secret_post (the same value as a body param) -- either is accepted, matching discovery's own token_endpoint_auth_methods_supported claim. */
function extractClientSecret(request: Request, b: Record<string, string>): string | undefined {
  const auth = request.headers.get("authorization") ?? "";
  if (auth.startsWith("Basic ")) {
    try {
      const [, secret] = atob(auth.slice(6)).split(":");
      if (secret) return secret;
    } catch {
      // malformed Basic header -- fall through to the body param, if any
    }
  }
  return b.client_secret;
}

async function handleToken(request: Request, env: Env): Promise<Response> {
  const contentType = request.headers.get("content-type") ?? "";
  const body = contentType.includes("application/json") ? await request.json() : Object.fromEntries((await safeFormData(request)).entries());
  const b = body as Record<string, string>;
  const clientSecret = extractClientSecret(request, b);

  if (b.grant_type === "refresh_token") return handleRefreshGrant(b, clientSecret, env);
  if (b.grant_type === "urn:ietf:params:oauth:grant-type:token-exchange") return handleTokenExchangeGrant(b, clientSecret, env);
  if (b.grant_type !== "authorization_code") {
    return err("only grant_type=authorization_code, grant_type=refresh_token, and grant_type=urn:ietf:params:oauth:grant-type:token-exchange are supported", 400);
  }

  const authCode = await consumeAuthCode(env, b.code ?? "");
  if (!authCode) return err("invalid or expired code", 400);
  if (authCode.redirect_uri !== b.redirect_uri) return err("redirect_uri mismatch", 400);

  const client = await getOidcClient(env, authCode.client_id);
  if (!client) return err("unknown client", 400);
  if (!(await requireClientAuth(client, clientSecret))) return err("invalid client credentials", 401);

  // PKCE is mandatory (handleAuthorize refuses to issue a code without a
  // code_challenge), so a stored auth code missing one is an invariant
  // violation, not a legitimate "this client skipped it" case -- fail
  // closed rather than silently accept.
  if (!authCode.code_challenge || !b.code_verifier || !(await verifyPkce(b.code_verifier, authCode.code_challenge))) {
    return err("PKCE verification failed", 400);
  }

  // Item 1: the authorize step that minted this code already checked
  // deactivation, but a code is good for several minutes -- checked
  // again here against whatever's current now, not what was true when
  // the code was issued.
  if (await isDeactivated(env, authCode.ward_did as Did)) {
    return err("this identity has been deactivated", 403);
  }

  const { idToken, accessToken } = await issueTokenPair(env, authCode.ward_did, authCode.client_id, authCode.nonce, authCode.scope, authCode.resource);
  const refreshToken = await issueRefreshToken(env, authCode.client_id, authCode.ward_did, authCode.scope, authCode.resource);

  return json({
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: ID_TOKEN_TTL_S,
    id_token: idToken,
    refresh_token: refreshToken,
    scope: authCode.scope,
  });
}

/**
 * grant_type=refresh_token -- rotates on every use (old token marked
 * revoked, new one issued in the same family). Presenting an
 * already-revoked token is the standard signal that one has been stolen
 * (a legitimate client never reuses a rotated-away token), so the
 * response is to revoke the WHOLE family, not just deny this one request.
 */
async function handleRefreshGrant(b: Record<string, string>, clientSecret: string | undefined, env: Env): Promise<Response> {
  if (!b.refresh_token) return err("refresh_token is required", 400);
  const tokenHash = await hashSecret(b.refresh_token);
  const stored = await getRefreshToken(env, tokenHash);
  if (!stored) return err("invalid refresh token", 400);

  if (stored.revoked) {
    await revokeRefreshTokenFamily(env, stored.family_id);
    return err("refresh token reuse detected -- this token and every other one issued from the same login have been revoked", 400);
  }
  if (new Date(stored.expires_at).getTime() < Date.now()) return err("refresh token expired", 400);

  const client = await getOidcClient(env, stored.client_id);
  if (!client) return err("unknown client", 400);
  if (!(await requireClientAuth(client, clientSecret))) return err("invalid client credentials", 401);

  // Item 1: an accepted deactivate already revokes every refresh token
  // this ward has outstanding (registrar.ts's own submitOperation), so
  // this is defense in depth, same reasoning as login.ts's own
  // isDeactivated check in verifyLogin -- never assume the only thing
  // standing between a deactivated identity and a fresh access token is
  // that revocation having already run.
  if (await isDeactivated(env, stored.ward_did as Did)) {
    return err("this identity has been deactivated", 403);
  }

  // RFC 8707 §2: a refresh request may narrow (never widen) the resource a
  // new token is scoped to. Only accepted when one was already established
  // at the original /authorize -- a client that never asked for resource
  // scoping can't introduce it later via refresh.
  let resource = stored.resource;
  if (b.resource) {
    if (!isValidResourceIndicator(b.resource)) return err("resource must be an absolute URI with no fragment (RFC 8707)", 400);
    if (!stored.resource) return err("this refresh token was not scoped to a resource at /authorize -- resource cannot be introduced at refresh time", 400);
    resource = b.resource;
  }

  await revokeRefreshToken(env, tokenHash);
  const { idToken, accessToken } = await issueTokenPair(env, stored.ward_did, stored.client_id, null, stored.scope, resource);
  const newRefreshToken = await issueRefreshToken(env, stored.client_id, stored.ward_did, stored.scope, resource, stored.family_id);

  return json({
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: ID_TOKEN_TTL_S,
    id_token: idToken,
    refresh_token: newRefreshToken,
    scope: stored.scope,
  });
}

/**
 * grant_type=urn:ietf:params:oauth:grant-type:token-exchange (RFC 8693,
 * registrar API spec §10) -- mints a token to act *as* `resource` (the
 * target DID), on behalf of whoever `subject_token` proves is actually
 * calling. Authorization is checkMutuality (@did-guardian/lib), the
 * same standing check resolution itself reports -- not just "is this
 * DID listed in guardians," which says nothing about whether it still
 * verifies, is deactivated, withdrew consent, or has rotated away from
 * the keys its entry names (F5, audit r3: the previous check was a
 * bare list membership test, despite its own comment claiming
 * otherwise). `resource` must be a ward this registrar itself
 * custodies -- there's no key material to produce a token for an
 * identity it doesn't hold.
 */
async function handleTokenExchangeGrant(b: Record<string, string>, clientSecret: string | undefined, env: Env): Promise<Response> {
  if (!b.subject_token) return err("subject_token is required", 400);
  if (!b.resource) return err("resource (the target DID to act as) is required", 400);
  if (!b.client_id) return err("client_id is required", 400);

  const client = await getOidcClient(env, b.client_id);
  if (!client) return err("unknown client", 400);
  if (!(await requireClientAuth(client, clientSecret))) return err("invalid client credentials", 401);

  const verified = await verifyAccessToken(env, b.subject_token);
  if (!verified) return err("subject_token is invalid, expired, or revoked", 400);
  const actorDid = verified.sub;
  const targetDid = b.resource;

  const targetHeld = await getHeldKey(env, targetDid);
  if (!targetHeld) return err(`"${targetDid}" is not an identity this registrar custodies -- it has no key material to issue a token for`, 400);

  // Item 1: checked for BOTH identities this grant ever concerns --
  // the actor (verifyAccessToken's own subject_token check above
  // already refuses a deactivated subject, but checked again here for
  // the same defense-in-depth reason as every other grant) and the
  // resource, which is never covered by that check at all (it's a bare
  // string in the request, not something a token was ever verified
  // against).
  if (await isDeactivated(env, actorDid as Did)) return err(`"${actorDid}" has been deactivated`, 403);
  if (await isDeactivated(env, targetDid as Did)) return err(`"${targetDid}" has been deactivated`, 403);

  const actingAsWard = actorDid !== targetDid;
  if (actingAsWard) {
    const targetLog = await getLog(env, targetDid);
    const verified = targetLog.length > 0 ? await verifyLog(targetDid as Did, targetLog) : undefined;
    const state = verified?.result === "valid" ? verified.state : undefined;
    const targetAnchor = verified?.result === "valid" ? await anchorOf(targetLog[0] as CreateOp) : undefined;
    const entry = state ? (state.guardians.find((g) => g.did === actorDid) ?? (state.successor?.did === actorDid ? state.successor : undefined)) : undefined;
    const standing = entry && targetAnchor ? await checkMutuality(targetDid as Did, targetAnchor, entry, makeResolveLog(env)) : "unavailable";
    if (standing !== "mutual") {
      return err(`"${actorDid}" is neither "${targetDid}" itself, nor a current, standing guardian of it (${standing})`, 403);
    }
  }

  // Audit r4, fix C: a delegated token's own scope was never checked
  // against anything -- a client could request (and receive) any
  // scope string at all, regardless of what the subject_token's own
  // holder was ever actually granted, or of whether this is a token
  // acting AS someone else entirely.
  const requestedScopes = (typeof b.scope === "string" && b.scope ? b.scope : "openid").split(/\s+/).filter(Boolean);

  // 1. Never wider than what the subject_token itself was granted --
  // a client cannot use token exchange to escalate past what its own
  // caller actually consented to.
  const grantedScopes = new Set(verified.scope);
  const excessive = requestedScopes.filter((s) => !grantedScopes.has(s));
  if (excessive.length > 0) return err(`requested scope exceeds the subject_token's own granted scope: ${excessive.join(" ")}`, 400);

  // 2. A token that acts AS a ward (actingAsWard) must never carry
  // create:managed-identity, or any other scope that makes this
  // registrar sign with the WARD's own held key on its behalf --
  // guardian standing authorizes acting for the ward under the
  // method's own rules, never an open-ended grant of the ward's own
  // Managed Identity API powers, which only the ward's own direct
  // consent can give.
  const FORBIDDEN_WHEN_ACTING_AS_WARD = new Set(["create:managed-identity"]);
  if (actingAsWard) {
    const forbidden = requestedScopes.filter((s) => FORBIDDEN_WHEN_ACTING_AS_WARD.has(s));
    if (forbidden.length > 0) return err(`a token acting as "${targetDid}" (not itself) may never carry: ${forbidden.join(" ")}`, 403);
  }

  const scope = requestedScopes.join(" ");
  const accessToken = await issueDelegatedAccessToken(env, targetDid, actorDid, b.client_id, scope);
  return json({
    access_token: accessToken,
    issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
    token_type: "Bearer",
    expires_in: ID_TOKEN_TTL_S,
    scope,
  });
}

/** POST /revoke (RFC 7009). A refresh token is looked up and marked revoked directly; an access/id token (a stateless JWT) is decoded (not re-verified -- RFC 7009 doesn't require the token still be valid to revoke it) just far enough to read its own jti, added to the revocation blocklist handleUserinfo already checks. Per RFC 7009 §2.2, an unrecognized or already-invalid token still returns 200 -- revocation is idempotent, never a way to probe which tokens exist. */
async function handleRevoke(request: Request, env: Env): Promise<Response> {
  const contentType = request.headers.get("content-type") ?? "";
  const body = contentType.includes("application/json") ? await request.json() : Object.fromEntries((await safeFormData(request)).entries());
  const b = body as Record<string, string>;
  if (!b.token) return err("token is required", 400);

  if (b.token_type_hint !== "access_token") {
    const stored = await getRefreshToken(env, await hashSecret(b.token));
    if (stored) {
      await revokeRefreshToken(env, stored.token_hash);
      return new Response(null, { status: 200 });
    }
  }
  const parts = b.token.split(".");
  if (parts.length === 3) {
    try {
      const payload = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0))));
      if (typeof payload.jti === "string") await insertRevokedJti(env, payload.jti, new Date().toISOString());
    } catch {
      // not a well-formed JWT -- nothing to revoke, still 200 per RFC 7009
    }
  }
  return new Response(null, { status: 200 });
}

export interface VerifiedAccessToken {
  sub: string;
  scope: string[];
}

/** Fetches and caches-for-this-request a foreign registrar's own JWKS, importing the key matching `kid`. No local caching across requests yet -- correctness first; a real cache is a reasonable follow-up once this sees enough traffic to matter. */
async function fetchForeignPublicKey(issuer: string, kid: string): Promise<JwtVerifyKey | null> {
  try {
    const resp = await fetch(`${issuer}/.well-known/jwks.json`);
    if (!resp.ok) return null;
    const jwks = (await resp.json()) as { keys?: Array<JsonWebKey & { kid?: string; pub?: string }> };
    const jwk = jwks.keys?.find((k) => k.kid === kid);
    if (!jwk) return null;
    return await importVerifyJwk(jwk);
  } catch {
    return null;
  }
}

/**
 * Shared bearer-token verification -- originally handleUserinfo's own
 * inline logic, now also used by registerPage.ts's own managed-identity
 * creation path (REQ: a managed identity's guardian must be derived from
 * a real, scope-checked access token's own sub, never a client-supplied
 * free-text field -- see that file's own header comment for why) and by
 * handleTokenExchangeGrant's own subject_token check.
 *
 * Accepts tokens issued by this registrar itself, or (new) by any other
 * registrar this operator explicitly trusts (FEDERATED_TRUSTED_ISSUERS) --
 * the real gap a cross-registrar Managed Identity API call surfaced: a
 * guardian's own identity doesn't have to live on this same registrar,
 * so a token proving who they are doesn't either. The issuer is read from
 * the token's own (unverified at this point) `iss` claim, then the token
 * is verified against *that* issuer's own key -- never trusted just
 * because it claims to be from a trusted domain. An issuer this operator
 * hasn't explicitly trusted is rejected outright, same as an issuer that
 * doesn't match this registrar's own domain at all.
 *
 * jti revocation (oidc_revoked_jti) is only ever checked for this
 * registrar's own tokens -- a foreign registrar's own revocation table
 * isn't visible here, the same limitation any JWT-based federation has
 * without a shared introspection endpoint. Short token TTLs bound the
 * exposure; this isn't solved further here.
 */
export async function verifyAccessToken(env: Env, token: string): Promise<VerifiedAccessToken | null> {
  const decoded = decodeJwtUnsafe(token);
  if (!decoded || typeof decoded.header.kid !== "string") return null;
  // Access tokens are ML-DSA-44 only, from this registrar and from every
  // federated issuer, so ECDSA forgery cannot produce one this registrar
  // accepts. verifyJwt also checks that the header alg matches the key.
  if (decoded.header.alg !== "ML-DSA-44") return null;
  const issuer = typeof decoded.payload.iss === "string" ? decoded.payload.iss : null;
  const selfIssuer = `https://${env.REGISTRAR_DOMAIN}`;

  let publicKey: JwtVerifyKey | null;
  let checkLocalRevocation: boolean;
  let federatedHostname: string | undefined;
  if (issuer === selfIssuer) {
    publicKey = (await getOrCreateSigningKeypair(env, "ML-DSA-44")).verifyKey;
    checkLocalRevocation = true;
  } else {
    const trusted = (env.FEDERATED_TRUSTED_ISSUERS ?? "").split(",").map((d) => d.trim()).filter(Boolean);
    if (!issuer || !trusted.includes(new URL(issuer).hostname)) return null;
    publicKey = await fetchForeignPublicKey(issuer, decoded.header.kid);
    checkLocalRevocation = false;
    federatedHostname = new URL(issuer).hostname;
  }
  if (!publicKey || publicKey.alg !== "ML-DSA-44") return null;

  const payload = await verifyJwt(token, publicKey);
  if (!payload || typeof payload.sub !== "string") return null;

  // Audit r4, fix C: an id_token carries no `typ` claim at all
  // (issueTokenPair's own two JWTs differ exactly there) -- every
  // caller of this function treats whatever it returns as proof of a
  // bearer-token-worthy access grant, so an id_token (meant only for
  // the client application that requested it to read, never to be
  // replayed as a credential) must never pass here. `aud` is also
  // required to be present -- a token this registrar itself issues
  // always sets one (the client, or a resource indicator); its
  // absence is not a shape this registrar's own tokens take.
  if (payload.typ !== "access") return null;
  if (typeof payload.aud !== "string" && !Array.isArray(payload.aud)) return null;

  // Audit r4, fix C: a federated token's own `sub` must actually
  // belong to the issuer that signed it -- otherwise a trusted peer
  // registrar (or anything that can get a token signed by one) could
  // simply claim to BE an identity on a domain it has no authority
  // over at all, including this registrar's own.
  if (federatedHostname) {
    const subDomain = parseGuardianDid(payload.sub)?.domain;
    if (subDomain !== federatedHostname) return null;
  }

  if (checkLocalRevocation && typeof payload.jti === "string" && (await isJtiRevoked(env, payload.jti))) return null;

  // Item 1: every caller of this function (handleUserinfo, the
  // token-exchange grant's own subject_token check, and index.ts's
  // bearer-authenticated /register) treats a non-null return as "this
  // bearer token is good" -- a still-unexpired access token minted
  // before this identity was deactivated must stop being good the
  // moment it is, not merely stop being mintable. A federated subject
  // has no local log, so this is always false for one (that
  // registrar's own problem, not checkable from here).
  if (await isDeactivated(env, payload.sub as Did)) return null;

  const scope = typeof payload.scope === "string" ? payload.scope.split(/\s+/).filter(Boolean) : [];
  return { sub: payload.sub, scope };
}

/** RFC 9728 §5.1: a protected resource's 401 names where to find its own metadata, so a generic (e.g. MCP) client can discover this registrar as the authorization server without being told out of band. */
function unauthorizedWithResourceMetadata(env: Env, message: string): Response {
  return new Response(JSON.stringify({ error: message }), {
    status: 401,
    headers: {
      "content-type": "application/json",
      "www-authenticate": `Bearer resource_metadata="https://${env.REGISTRAR_DOMAIN}/.well-known/oauth-protected-resource"`,
    },
  });
}

async function handleUserinfo(request: Request, env: Env): Promise<Response> {
  const auth = request.headers.get("authorization") ?? "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
  if (!token) return unauthorizedWithResourceMetadata(env, "missing bearer token");

  const verified = await verifyAccessToken(env, token);
  if (!verified) return unauthorizedWithResourceMetadata(env, "invalid, expired, or revoked token");

  const nameEntry = await getNameEntryByDid(env, verified.sub);
  // The root identity's own name is "" (names' own sentinel, not a real
  // display name) -- confirmed live this was a real problem, not
  // theoretical: an empty-string name claim is exactly the kind of thing a
  // relying party's own validation can choke on. Same fallback agentCard.ts
  // already uses for this identity's display name elsewhere, not a new
  // convention invented here.
  const name = nameEntry?.name || env.REGISTRAR_DOMAIN;
  const claims: Record<string, unknown> = { sub: verified.sub, name, ...(await emailClaims(env, verified.sub as Did, verified.scope)) };
  return json(claims);
}
