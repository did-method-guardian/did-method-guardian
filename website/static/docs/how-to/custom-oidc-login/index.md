---
layout: docs-sidebar
title: "Sign in via custom OIDC"
description: "Register an OAuth client with a registrar's OpenID Connect provider, configure a relying party with PKCE, and sign in with a did:guardian identity."
---
<script type="application/ld+json">
{
  "@context": "https://schema.org",
  "@type": "TechArticle",
  "headline": "Sign in via custom OIDC",
  "description": "Register an OAuth client with a registrar's OpenID Connect provider, configure a relying party with PKCE, and sign in with a did:guardian identity.",
  "url": "https://guardianspec.org/docs/how-to/custom-oidc-login/",
  "about": { "@type": "SoftwareSourceCode", "name": "did:guardian", "codeRepository": "https://github.com/did-method-guardian/did-method-guardian", "programmingLanguage": "TypeScript" }
}
</script>

# Sign in via custom OIDC

The reference registrar is an OpenID Connect provider. Any relying party that supports a custom OIDC provider with PKCE can use it to sign people in with a did:guardian identity. The examples use guardianspec.org. Replace it with your registrar's domain.

**Background.** The OIDC provider is a feature of the reference registrar, not of the did:guardian method. Another conformant registrar may not offer it. See the [registrar API](/docs/registrar/#5-login--oidc) for the full surface.

## What you need

- A relying party that supports the authorization code flow, PKCE with `S256`, and ES256-signed ID tokens.
- The relying party's callback URL.
- A did:guardian identity on the registrar, with its login secret.

## 1. Check the provider

```bash {linenos=false}
curl https://guardianspec.org/.well-known/openid-configuration
```

The issuer is `https://guardianspec.org`. The response lists `"code_challenge_methods_supported": ["S256"]` and `"scopes_supported": ["openid", "email", "create:managed-identity"]`.

## 2. Register an OAuth client

Client registration follows [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591) and needs no account.

```bash {linenos=false}
curl -X POST https://guardianspec.org/oauth/register-client \
  -H "Content-Type: application/json" \
  -d '{"redirect_uris": ["https://your-app.example.com/oauth/callback"], "client_name": "My App"}'
```

```json {linenos=false}
{
  "client_id": "...",
  "client_id_issued_at": 1796043229,
  "redirect_uris": ["https://your-app.example.com/oauth/callback"],
  "client_name": "My App",
  "token_endpoint_auth_method": "client_secret_basic",
  "registration_access_token": "...",
  "registration_client_uri": "https://guardianspec.org/oauth/register-client/...",
  "client_secret": "..."
}
```

Save `client_secret` and `registration_access_token`. Each is shown once.

For a mobile app or single-page app with no server, add `"token_endpoint_auth_method": "none"` to the request. The response then has no `client_secret`, and the client authenticates with PKCE alone.

To read the registration later, send `GET` to `registration_client_uri` with `Authorization: Bearer <registration_access_token>`.

## 3. Configure the relying party

| Setting | Value |
|---|---|
| Issuer or discovery URL | `https://guardianspec.org` |
| Client ID | `client_id` |
| Client secret | `client_secret`, or none for a public client |
| Token endpoint auth | `client_secret_basic` or `client_secret_post` |
| Scopes | `openid email` |
| PKCE | On, `S256` |

The `redirect_uri` the relying party sends must match a registered URI exactly.

## 4. Sign in

The relying party sends you to the registrar's login form. Enter your identity's name and login secret. The name field accepts `alice` or `alice@guardianspec.org`. If the relying party passes `login_hint`, the field is filled in for you.

To sign in as the registrar's root identity, enter `_@guardianspec.org`. Bare `_` and `@guardianspec.org` also work where the form allows them.

On first sign-in, approve the consent screen. The registrar remembers an approval for each client and identity. It asks again only when the client requests a scope that wasn't approved before.

## Result

The token response contains an `id_token`, an `access_token`, and a `refresh_token`. ID and access tokens expire after 1 hour. Refresh tokens expire after 30 days and rotate on each use.

| Claim | Where | Value |
|---|---|---|
| `iss` | ID token, access token | `https://guardianspec.org` |
| `sub` | ID token, access token, `/userinfo` | The identity's DID, for example `did:guardian:guardianspec.org:alice` |
| `aud` | ID token, access token | The `client_id` |
| `email`, `email_verified` | ID token, `/userinfo` | `alice@guardianspec.org`. Present only with the `email` scope and a verified forwarding address. |
| `name` | `/userinfo` only | The identity's name. The root identity returns the registrar domain. |

`email` is always the identity's address on the registrar's domain. It never reveals where mail is forwarded. The `profile` scope adds no claims.

## Validate tokens

- Verify the signature with the keys at `https://guardianspec.org/.well-known/jwks.json`. The algorithm is ES256.
- Check that `iss` is the issuer and `aud` is your `client_id`. If you sent a `resource` parameter at `/authorize`, `aud` is that resource instead.
- Send only the `access_token` as a bearer token. Access tokens carry `"typ": "access"`. The registrar's endpoints reject an ID token.

## Troubleshooting

- **`code_challenge is required`.** Turn on PKCE with `S256` in the relying party.
- **`redirect_uri not registered for this client`.** Register the exact callback URL.
- **No `email` claim.** Request the `email` scope, and set up and verify email forwarding for the identity on the account dashboard.
- **The relying party expects an email as the subject.** `sub` is always the DID. Map users by `email`, or invite the identity by hand in the relying party.
- **Signed in as the wrong identity.** Sign out at `/account`, or have the relying party send `login_hint`. The registrar shows the login form when the hint doesn't match the current session.
- **`prompt` has no effect.** The registrar ignores the `prompt` parameter.

## Next steps

- Let one identity act as another it guards with [token exchange](/docs/registrar/#10-delegation-chain-tokens-token-exchange).
- Create identities from your app with the [Managed Identity API](/docs/registrar/#9-managed-identity-api).
- Run your own provider: [Self-host a registrar](/docs/how-to/self-host/).
