# @did-guardian/server

The reference, self-hostable registrar + OIDC provider + email proxy for the [`did:guardian`](../../website/content/docs/index.md) method. Anyone can run their own instance on their own domain; this package doesn't assume it's any one specific deployment's own.

## What this is

A single Cloudflare Worker implementing:
- **The registrar**: `GET /.well-known/guardian/:name[/log]`, `POST /.well-known/guardian/:name/operations` -- the method-required surface every conformant registrar exposes ([REQ-10-1](https://guardianspec.org/docs/did-guardian-spec-v1.0.0/#req-10-1)) -- plus `POST /register`, this registrar's own convenience for a server-generated key (a registrar-profile feature, not part of the method itself).
- **An OIDC provider**: authorization code + mandatory PKCE, refresh tokens, revocation, JWT ID tokens, JWKS, discovery, and self-service dynamic client registration (`POST /oauth/register-client`, RFC 7591) -- "Sign in with did:guardian" for any relying party. Access tokens are always signed with ML-DSA-44 (RFC 9964). ID tokens are signed with ES256 (the default) or ML-DSA-44, as each client chooses with `id_token_signed_response_alg`. See [Post-quantum security](https://guardianspec.org/docs/post-quantum/).
- **An account dashboard** (`GET /account`): a real page for a person to log in and manage their own identity directly -- activity, guardians, connected apps, key rotation, deactivation.
- **An admin console** (`GET /admin`): for the root identity specifically -- lists every account on this deployment, creates new ones, and manages registered OAuth clients. A guardian can't be set at creation time here either -- its own cooperation can't be assumed -- add one afterward through the adopt flow, same as any other account. Useful on any deployment, but the only way to create accounts on a **closed** one (`REGISTRATION_MODE=closed`), which blocks anonymous public self-service at `/register`.
- **Email proxying**: receive-and-forward (not mailbox hosting) for `name@your-domain`, plus the outbound forwarding-verification send that goes with it, via a configurable provider -- never locked to one vendor (see §5 below).

## Setting up your own instance

### 1. D1 database

```
npx wrangler d1 create guardian-server
```

Copy the resulting `database_id` into `wrangler.jsonc`'s `d1_databases[0].database_id` (replacing the `REPLACE_ME` placeholder), then apply migrations:

```
npm run db:migrate:remote
```

### 2. Secrets and config

```
npx wrangler secret put KEY_ENCRYPTION_KEY   # 32 random bytes, base64 -- e.g. `openssl rand -base64 32`
```

`KEY_ENCRYPTION_KEY` encrypts every held private key and OIDC signing key with AES-256-GCM. Never change it. A changed key makes every stored private key unreadable, and the error names both key ids. Rotation is not supported yet.

`wrangler.jsonc` sets `"compatibility_flags": ["webcrypto_modern_algorithms"]`. Keep it: it gives the registrar the runtime's built-in ML-DSA-44. Without it, the registrar falls back to pure JavaScript ML-DSA-44, which works but uses more CPU.

Optional `vars`: `PBKDF2_ITERATIONS` (default 100,000, which fits the Workers Free plan; OWASP recommends 600,000 on a paid plan; values below 100,000 are rejected) and `OIDC_ES256` (set to `"disabled"` to sign every ID token with ML-DSA-44 and remove the ES256 key from the JWKS).

Set `REGISTRAR_DOMAIN` in `wrangler.jsonc`'s `vars` to your actual domain (e.g. `acme.com`). Every identity this instance creates will be `did:guardian:<your-domain>:<name>`.

### 3. Route the Worker to your domain

Add a route in `wrangler.jsonc` (or the Cloudflare dashboard) binding your domain to this Worker, then `npm run deploy`.

### 4. Register OIDC clients

Self-service: `POST /oauth/register-client` (RFC 7591) -- see the registrar API spec's own §5.1. No manual D1 insert needed any more.

### 5. Email proxying (optional)

Two separate things to set up, matching the two separate things this does:

- **Receiving** (`name@your-domain` -> forwarded to a real inbox): enable Cloudflare Email Routing for your zone, and add a route sending incoming mail to this Worker (Cloudflare dashboard: Email > Email Routing > Email Workers). No code or binding changes needed on this side -- the `email()` handler already exported here is what Cloudflare Email Routing invokes.
- **Sending** (the email-forwarding verification link, from `postmaster@your-domain`): pick a provider and set `EMAIL_PROVIDER` (in `wrangler.jsonc`'s own `vars`) to one of `cloudflare-native` | `mailchannels` | `resend`. Never locked to one vendor -- see `emailProviders.ts` for the full list and how to add another (one small function, same shape, registered in `EMAIL_PROVIDERS`).

  **Easiest if you're already on Cloudflare: `cloudflare-native`.** No external account, no API key -- Cloudflare's own native Email Sending binding (public beta). One-time setup per domain:

  ```
  npx wrangler email sending enable your-domain.com   # Cloudflare then manages SPF/DKIM itself
  ```

  Uncomment the `send_email` binding and `EMAIL_PROVIDER` line already provided (commented out) in `wrangler.jsonc`. Needs the Workers Paid plan. `wrangler email sending list` confirms which domains are already enabled.

  **Not on Cloudflare, or would rather not depend on this one Workers-specific option: `mailchannels` or `resend`.** Both need an API key set as a secret, matching the provider name:

  ```
  npx wrangler secret put MAILCHANNELS_API_KEY   # or RESEND_API_KEY, matching EMAIL_PROVIDER
  ```

  Note on MailChannels specifically: their own free, keyless integration for Cloudflare Workers (DNS "domain lockdown" TXT record, no API key) was shut down in mid-2024 -- the current MailChannels option here is their paid Email API (100/day free tier), authenticated with a real API key, not a DNS record.

  Without `EMAIL_PROVIDER` configured at all, outbound sends fail with a clear "no email provider configured" error rather than a vendor-specific HTTP status.

## Local development

```
npm run db:migrate:local
npm run dev
```

`.dev.vars` (gitignored) needs at minimum:

```
KEY_ENCRYPTION_KEY="<base64, 32 bytes>"
EMAIL_PROVIDER="log"
```

`EMAIL_PROVIDER="log"` prints every outbound email to this Worker's own console instead of actually sending it -- real local testing of the email-forwarding verification flow, without needing a real provider account. Never set this in a real deployment; there's no delivery behind it.

## Tests

```
npm test
```

Most of this (OIDC client auth, D1 query helpers, the registrar's own acceptance logic, email-proxying's decision logic) runs against a minimal fake D1 binding, not a live database -- fast, and enough for anything that's really testing one query or one function's own logic. `http-endpoints.test.ts` is the exception: it spins up a real local `wrangler dev` plus a scratch D1 and drives the actual HTTP surface end to end (registration, login, adopt, confirm-adopt, take-custody, the voting page's own form flow, and more) -- see that file for which parts of the registrar/OIDC/account surface are covered live versus by a narrower unit test elsewhere.
