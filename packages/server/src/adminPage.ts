// The admin console -- lets a registrar's own root identity (the only
// identity that can plausibly claim "I operate this domain," same test
// ROOT_WARD_NAME already establishes) list and create accounts for other
// people or agents on this registrar, without exposing public self-service
// registration (REGISTRATION_MODE=closed, env.ts). Available on every
// deployment regardless of that setting -- a generically useful capability
// for any operator, not just closed ones. Same first-party-HTML-page
// pattern as accountPage.ts/registerPage.ts, wrapping the exact same
// registerWard function those already use, never a separate code path.
//
// Delegated admins (the `admins` table, db.ts): root can name another
// account that gets the same console capabilities, so an operator who
// mostly signs in as a named identity (e.g. for a third-party OIDC
// integration) doesn't have to keep switching to root's own separate
// login just to use this console. Granting/revoking that access stays
// root-only -- see requireRootSession vs. requireAdminSession below.

import type { Env } from "./env.js";
import { safeFormData } from "./http.js";
import { html, escapeHtml, pageShell, secretBox } from "./htmlPage.js";
import { readCookie, resolveSession } from "./login.js";
import { registerIdentity } from "./profile.js";
import { RegistrarError } from "./registrarError.js";
import { registerOidcClient } from "./oidc.js";
import { getNameEntryByDid, getNameEntry, listNames, listOidcClients, deleteOidcClient, isAdmin, listAdmins, grantAdmin, revokeAdmin } from "./db.js";
import type { Did } from "@did-guardian/lib";

const SESSION_COOKIE = "gw_session";
const MIN_PASSWORD_LENGTH = 12;

interface AdminSession {
  did: Did;
  /** Root can also grant/revoke admin access (requireRootSession); a delegated admin can use the console but not change who else can. */
  isRoot: boolean;
}

async function currentSessionDid(request: Request, env: Env): Promise<Did | null> {
  const sessionId = readCookie(request, SESSION_COOKIE);
  return sessionId ? ((await resolveSession(env, sessionId)) as Did | null) : null;
}

const notLoggedIn = () => new Response(null, { status: 302, headers: { location: `/guardian-login?return_to=${encodeURIComponent("/admin")}` } });

/** Root, or a named account root has delegated admin access to (the `admins` table). */
async function requireAdminSession(request: Request, env: Env): Promise<AdminSession | Response> {
  const wardDid = await currentSessionDid(request, env);
  if (!wardDid) return notLoggedIn();
  const nameEntry = await getNameEntryByDid(env, wardDid);
  if (nameEntry?.name === "") return { did: wardDid, isRoot: true };
  if (await isAdmin(env, wardDid)) return { did: wardDid, isRoot: false };
  return html(pageShell("Not available", `<h1>Not available</h1><p class="error">This page is only available to this registrar's own root identity, or an account root has given admin access.</p>`), 403);
}

/** Granting/revoking admin access stays root-only, so the set of admins can't grow on its own say-so. */
async function requireRootSession(request: Request, env: Env): Promise<Did | Response> {
  const wardDid = await currentSessionDid(request, env);
  if (!wardDid) return notLoggedIn();
  const nameEntry = await getNameEntryByDid(env, wardDid);
  if (!nameEntry || nameEntry.name !== "") {
    return html(pageShell("Not available", `<h1>Not available</h1><p class="error">This page is only available to this registrar's own root identity.</p>`), 403);
  }
  return wardDid;
}

function adminsSectionBody(admins: Array<{ did: string; granted_by: string; created_at: string }>, isRoot: boolean): string {
  const rows = admins.length
    ? `<ul class="signers">${admins
        .map(
          (a) =>
            `<li>${escapeHtml(a.did)} <span class="hint">(granted ${escapeHtml(a.created_at)})</span>${
              isRoot
                ? ` <form method="post" action="/admin/admins/${encodeURIComponent(a.did)}/revoke" class="inline" onsubmit="return confirm('Revoke admin access for ${escapeHtml(a.did).replace(/'/g, "\\'")}? They can still use their own account normally -- this only removes console access.');"><button type="submit" class="danger">Revoke</button></form>`
                : ""
            }</li>`,
        )
        .join("")}</ul>`
    : `<p class="hint">No delegated admins yet -- only root has console access.</p>`;
  return `
    <h2>Admins</h2>
    <p class="hint">Who can use this console, beyond root itself.</p>
    ${rows}
    ${
      isRoot
        ? `<form method="post" action="/admin/admins/grant">
             <label>Grant admin access to <input name="name" required pattern="[a-z0-9][a-z0-9-]{1,30}[a-z0-9]" placeholder="e.g. troy"></label>
             <button type="submit">Grant</button>
           </form>`
        : `<p class="hint">Only this registrar's root identity can grant or revoke admin access.</p>`
    }
  `;
}

export async function handleAdminPage(request: Request, env: Env): Promise<Response> {
  const session = await requireAdminSession(request, env);
  if (session instanceof Response) return session;

  const names = await listNames(env, env.REGISTRAR_DOMAIN);
  const rows = names.length
    ? `<ul class="signers">${names
        .map((n) => `<li>${escapeHtml(n.name || "_ (root)")} -- ${escapeHtml(n.did)} <span class="hint">(created ${escapeHtml(n.created_at)})</span></li>`)
        .join("")}</ul>`
    : `<p class="hint">No accounts yet.</p>`;

  const admins = await listAdmins(env);

  const body = `
    <h1>Admin console</h1>
    <p class="hint">Accounts on this registrar -- ${names.length} total.</p>
    ${rows}
    <p><a href="/admin/create-account">Create a new account</a></p>
    <p><a href="/admin/apps">Manage OAuth apps</a> <span class="hint">(for third-party sign-in integrations like Tailscale, Vercel, etc.)</span></p>
    ${adminsSectionBody(admins, session.isRoot)}
    <p><a href="/account">Back to your own account</a></p>
  `;
  return html(pageShell("Admin console", body));
}

export async function handleAdminGrantForm(request: Request, env: Env): Promise<Response> {
  const rootDid = await requireRootSession(request, env);
  if (rootDid instanceof Response) return rootDid;

  const form = await safeFormData(request);
  const name = String(form.get("name") ?? "").trim();
  const target = await getNameEntry(env, env.REGISTRAR_DOMAIN, name);
  if (!target) {
    return html(pageShell("Admin console", `<h1>Admin console</h1><p class="error">No account named "${escapeHtml(name)}" exists on this registrar.</p><p><a href="/admin">Back to admin console</a></p>`), 400);
  }
  if (target.name === "") {
    return html(pageShell("Admin console", `<h1>Admin console</h1><p class="error">Root already has full console access -- there's nothing to grant.</p><p><a href="/admin">Back to admin console</a></p>`), 400);
  }
  await grantAdmin(env, target.did, rootDid, new Date().toISOString());
  return new Response(null, { status: 302, headers: { location: "/admin" } });
}

export async function handleAdminRevoke(request: Request, env: Env, did: string): Promise<Response> {
  const rootDid = await requireRootSession(request, env);
  if (rootDid instanceof Response) return rootDid;
  await revokeAdmin(env, did);
  return new Response(null, { status: 302, headers: { location: "/admin" } });
}

function createAccountFormBody(opts: { nameValue?: string; error?: string; credentialMode?: "generate" | "password" } = {}): string {
  const mode = opts.credentialMode ?? "generate";
  return `
    <h1>Create an account</h1>
    <p class="hint">For a team member, family member, or an agent you manage. They can sign in with the name below, or change their own password any time afterward from their own account dashboard.</p>
    ${opts.error ? `<p class="error">${escapeHtml(opts.error)}</p>` : ""}
    <form method="post" action="/admin/create-account" id="admin-create-form">
      <label>Name <input name="name" value="${escapeHtml(opts.nameValue ?? "")}" autocomplete="username" autofocus required pattern="[a-z0-9][a-z0-9-]{1,30}[a-z0-9]"></label>
      <p class="hint">A guardian can be added afterward through the adopt flow -- a guardian's own cooperation can't be assumed at creation time.</p>
      <fieldset style="border:0; padding:0; margin:1rem 0 0;">
        <label style="display:flex; align-items:center; gap:.4rem; font-weight:400;"><input type="radio" name="credential_mode" value="generate" ${mode === "generate" ? "checked" : ""} style="display:inline; width:auto; min-height:0;"> Generate a secure login secret</label>
        <label style="display:flex; align-items:center; gap:.4rem; font-weight:400; margin-top:.4rem;"><input type="radio" name="credential_mode" value="password" ${mode === "password" ? "checked" : ""} style="display:inline; width:auto; min-height:0;"> Set an initial password myself</label>
      </fieldset>
      <div id="password-fields" ${mode === "password" ? "" : "hidden"}>
        <label>Password <small>(at least ${MIN_PASSWORD_LENGTH} characters)</small> <input id="password-field" type="password" name="password" autocomplete="new-password" minlength="${MIN_PASSWORD_LENGTH}" ${mode === "password" ? "required" : ""}></label>
        <label>Confirm password <input id="password-confirm-field" type="password" name="password_confirm" autocomplete="new-password" minlength="${MIN_PASSWORD_LENGTH}" ${mode === "password" ? "required" : ""}></label>
      </div>
      <button type="submit">Create account</button>
    </form>
    <p><a href="/admin">Back to admin console</a></p>
    <script>
      (function () {
        var form = document.getElementById('admin-create-form');
        var fields = document.getElementById('password-fields');
        var pw = document.getElementById('password-field');
        var confirm = document.getElementById('password-confirm-field');
        function sync() {
          var isPassword = form.credential_mode.value === 'password';
          fields.hidden = !isPassword;
          pw.required = isPassword;
          confirm.required = isPassword;
        }
        Array.prototype.forEach.call(form.credential_mode, function (r) { r.addEventListener('change', sync); });
        sync();
      })();
    </script>
  `;
}

export async function handleAdminCreateAccountPage(request: Request, env: Env): Promise<Response> {
  const session = await requireAdminSession(request, env);
  if (session instanceof Response) return session;
  return html(pageShell("Create account", createAccountFormBody()));
}

export async function handleAdminCreateAccountForm(request: Request, env: Env): Promise<Response> {
  const session = await requireAdminSession(request, env);
  if (session instanceof Response) return session;

  const form = await safeFormData(request);
  const name = String(form.get("name") ?? "");
  const credentialMode = form.get("credential_mode") === "password" ? "password" : "generate";

  let password: string | undefined;
  if (credentialMode === "password") {
    const pw = String(form.get("password") ?? "");
    const confirm = String(form.get("password_confirm") ?? "");
    if (pw.length < MIN_PASSWORD_LENGTH) {
      return html(pageShell("Create account", createAccountFormBody({ nameValue: name, credentialMode, error: `Password must be at least ${MIN_PASSWORD_LENGTH} characters.` })), 400);
    }
    if (pw !== confirm) {
      return html(pageShell("Create account", createAccountFormBody({ nameValue: name, credentialMode, error: "Passwords don't match." })), 400);
    }
    password = pw;
  }

  let result: { did: string; loginSecret?: string };
  try {
    result = await registerIdentity(env, name, { password });
  } catch (e) {
    if (e instanceof RegistrarError) {
      return html(pageShell("Create account", createAccountFormBody({ nameValue: name, credentialMode, error: e.message })), e.status);
    }
    throw e;
  }

  const body = `
    <h1>Account created</h1>
    <p class="hint">${escapeHtml(result.did)}</p>
    ${
      result.loginSecret
        ? `<p class="hint">Login secret -- shown once, right now. Relay it to whoever this account is for; there's no other way to see it again (though they can always issue a new one, or set their own password, from their own account dashboard).</p>
           <dl><dt>Login secret</dt><dd>${secretBox(result.loginSecret)}</dd></dl>`
        : `<p class="hint">The password you set is ready to use -- share it with whoever this account is for; they can change it any time from their own account dashboard.</p>`
    }
    <p><a href="/admin/create-account">Create another</a> -- <a href="/admin">Back to admin console</a></p>
  `;
  return html(pageShell("Account created", body), 201);
}

// OAuth Apps -- the admin-console UI for RFC 7591 dynamic client
// registration (oidc.ts), for a third-party product's own "custom OIDC"
// integration (Tailscale, Vercel, etc.): the registrar-wide equivalent of
// "create an account," but for an application instead of a person. One
// app registration here serves every account on this registrar, the same
// way a company's own Okta/Azure AD admin sets up a third-party
// integration once for the whole directory, not once per employee --
// registering a client was never tied to any one ward (no owner column on
// oidc_clients), this just gives that existing fact a UI instead of
// requiring curl and raw JSON to use it.
//
// Deliberately minimal: name + one or more redirect URIs is everything a
// real third-party integration's own setup docs ever ask the admin to
// provide on this side. Always a confidential client (client_secret_basic)
// -- a public client (token_endpoint_auth_method: "none") is for a
// different situation (a native/mobile app with no secret to protect)
// that doesn't fit "set up Tailscale SSO," and isn't exposed here to keep
// the form from asking a non-technical admin to make a decision that
// doesn't apply to what they're actually doing.

function appsListBody(apps: Array<{ client_id: string; name: string; redirect_uris: string; created_at: string }>): string {
  const rows = apps.length
    ? `<ul class="signers">${apps
        .map((a) => {
          const uris = (JSON.parse(a.redirect_uris) as string[]).map(escapeHtml).join(", ");
          return `<li>${escapeHtml(a.name)} <span class="hint">(${uris}, created ${escapeHtml(a.created_at)})</span>
            <form method="post" action="/admin/apps/${encodeURIComponent(a.client_id)}/delete" class="inline" onsubmit="return confirm('Remove ${escapeHtml(a.name).replace(/'/g, "\\'")}? Anyone currently signed in through it will be signed out.');">
              <button type="submit" class="danger">Remove</button>
            </form></li>`;
        })
        .join("")}</ul>`
    : `<p class="hint">No apps registered yet.</p>`;
  return `
    <h1>OAuth apps</h1>
    <p class="hint">Third-party applications that let someone sign in with a Guardian ID on this registrar -- ${apps.length} total.</p>
    ${rows}
    <p><a href="/admin/apps/new">Add an app</a></p>
    <p><a href="/admin">Back to admin console</a></p>
  `;
}

export async function handleAdminAppsPage(request: Request, env: Env): Promise<Response> {
  const session = await requireAdminSession(request, env);
  if (session instanceof Response) return session;
  const apps = await listOidcClients(env);
  return html(pageShell("OAuth apps", appsListBody(apps)));
}

function newAppFormBody(opts: { nameValue?: string; redirectUrisValue?: string; error?: string } = {}): string {
  return `
    <h1>Add an app</h1>
    <p class="hint">For a third-party product's own "sign in with OIDC" or "custom OIDC" setup. It'll ask you to paste the Client ID and Client Secret shown after you submit this -- check its own setup docs for the exact redirect URI it needs first.</p>
    ${opts.error ? `<p class="error">${escapeHtml(opts.error)}</p>` : ""}
    <form method="post" action="/admin/apps/new">
      <label>App name <small>(for your own reference)</small> <input name="name" value="${escapeHtml(opts.nameValue ?? "")}" autofocus required placeholder="e.g. Tailscale"></label>
      <label>Redirect URI(s) <small>(one per line, exactly as the app's own docs specify)</small>
        <textarea name="redirect_uris" rows="3" required placeholder="https://example.com/oauth/callback">${escapeHtml(opts.redirectUrisValue ?? "")}</textarea>
      </label>
      <button type="submit">Create app</button>
    </form>
    <p><a href="/admin/apps">Back to OAuth apps</a></p>
  `;
}

export async function handleAdminAppsNewPage(request: Request, env: Env): Promise<Response> {
  const session = await requireAdminSession(request, env);
  if (session instanceof Response) return session;
  return html(pageShell("Add an app", newAppFormBody()));
}

export async function handleAdminAppsNewForm(request: Request, env: Env): Promise<Response> {
  const session = await requireAdminSession(request, env);
  if (session instanceof Response) return session;

  const form = await safeFormData(request);
  const name = String(form.get("name") ?? "").trim();
  const redirectUrisRaw = String(form.get("redirect_uris") ?? "");
  const redirectUris = redirectUrisRaw
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean);

  if (!name) {
    return html(pageShell("Add an app", newAppFormBody({ redirectUrisValue: redirectUrisRaw, error: "App name is required." })), 400);
  }
  if (redirectUris.length === 0) {
    return html(pageShell("Add an app", newAppFormBody({ nameValue: name, error: "At least one redirect URI is required." })), 400);
  }
  for (const uri of redirectUris) {
    try {
      new URL(uri);
    } catch {
      return html(pageShell("Add an app", newAppFormBody({ nameValue: name, redirectUrisValue: redirectUrisRaw, error: `"${uri}" isn't a valid URL.` })), 400);
    }
  }

  const result = await registerOidcClient(env, redirectUris, name, "client_secret_basic");

  const body = `
    <h1>App created</h1>
    <p class="hint">${escapeHtml(name)} can now be used for sign-in by any account on this registrar.</p>
    <p class="hint">Client Secret -- shown once, right now. Paste both of these into ${escapeHtml(name)}'s own OIDC setup now; there's no other way to see the secret again (removing this app and creating a new one is the only way to get a new one).</p>
    <dl>
      <dt>Client ID</dt><dd>${secretBox(result.client_id)}</dd>
      <dt>Client Secret</dt><dd>${secretBox(result.client_secret ?? "")}</dd>
    </dl>
    <p><a href="/admin/apps">Back to OAuth apps</a></p>
  `;
  return html(pageShell("App created", body), 201);
}

export async function handleAdminAppsDelete(request: Request, env: Env, clientId: string): Promise<Response> {
  const session = await requireAdminSession(request, env);
  if (session instanceof Response) return session;
  await deleteOidcClient(env, clientId);
  return new Response(null, { status: 302, headers: { location: "/admin/apps" } });
}
