// JWTs for the OIDC layer, in the JOSE wire format
// (base64url(header).base64url(payload).base64url(signature)).
//
// Two algorithms:
// - ML-DSA-44 (RFC 9964: kty "AKP", alg "ML-DSA-44", empty context string).
//   Every access token uses it, and this registrar accepts no other
//   algorithm for an access token, so a party that could forge ECDSA
//   signatures cannot forge a credential this registrar honours.
// - ES256, offered for ID tokens only, because most relying-party libraries
//   cannot yet verify ML-DSA. A client chooses with
//   id_token_signed_response_alg; an operator can disable ES256 entirely.

import { classifyKey, fromMultibaseBase64url, generateKeypair, signRawBytes, toMultibaseBase64url, verifyRawBytes, ML_DSA_44 } from "@did-guardian/lib";

export type JwtAlg = "ML-DSA-44" | "ES256";

function b64url(bytes: ArrayBuffer | Uint8Array): string {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (const b of arr) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function b64urlJson(obj: unknown): string {
  return b64url(new TextEncoder().encode(JSON.stringify(obj)));
}

/** A public key that verifies JWTs of one algorithm. */
export type JwtVerifyKey = { alg: "ES256"; key: CryptoKey } | { alg: "ML-DSA-44"; multikey: string };

export interface SigningKeypair {
  alg: JwtAlg;
  kid: string;
  publicKeyJwk: JsonWebKey & { kid: string; alg: JwtAlg; use: "sig"; pub?: string };
  verifyKey: JwtVerifyKey;
  sign(data: Uint8Array): Promise<Uint8Array>;
}

const ES256_PARAMS = { name: "ECDSA", namedCurve: "P-256" } as const;

/** Generates a key for `alg`, as stored in oidc_signing_keys: public key and private key, both base64url. ES256: SPKI and PKCS8. ML-DSA-44: Multikey and 32-byte seed. */
export async function generateSigningKey(alg: JwtAlg): Promise<{ publicKey: string; privateKey: string }> {
  if (alg === "ML-DSA-44") return generateKeypair();
  const pair = await crypto.subtle.generateKey(ES256_PARAMS, true, ["sign", "verify"]);
  return {
    publicKey: b64url(await crypto.subtle.exportKey("spki", pair.publicKey)),
    privateKey: b64url((await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer),
  };
}

/** Imports a stored signing key (see generateSigningKey for the formats). */
export async function importSigningKeypair(alg: JwtAlg, publicKey: string, privateKey: string, kid: string): Promise<SigningKeypair> {
  if (alg === "ML-DSA-44") {
    const raw = fromMultibaseBase64url(publicKey).slice(ML_DSA_44.header.length);
    return {
      alg,
      kid,
      publicKeyJwk: { kty: "AKP", alg, pub: b64url(raw), use: "sig", kid },
      verifyKey: { alg, multikey: publicKey },
      async sign(data) {
        return fromMultibaseBase64url(await signRawBytes(data, privateKey));
      },
    };
  }
  const pub = await crypto.subtle.importKey("spki", b64urlDecode(publicKey) as BufferSource, ES256_PARAMS, true, ["verify"]);
  const priv = await crypto.subtle.importKey("pkcs8", b64urlDecode(privateKey) as BufferSource, ES256_PARAMS, false, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", pub);
  return {
    alg,
    kid,
    publicKeyJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, alg, use: "sig", kid },
    verifyKey: { alg, key: pub },
    async sign(data) {
      return new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, priv, data as BufferSource));
    },
  };
}

/** Imports a public JWK from another issuer's JWKS. Returns null for anything but a well-formed ML-DSA-44 or ES256 key. */
export async function importVerifyJwk(jwk: JsonWebKey & { pub?: string }): Promise<JwtVerifyKey | null> {
  try {
    if (jwk.kty === "AKP" && jwk.alg === "ML-DSA-44" && typeof jwk.pub === "string") {
      const multikey = toMultibaseBase64url(new Uint8Array([...ML_DSA_44.header, ...b64urlDecode(jwk.pub)]));
      return classifyKey(multikey).status === "valid" ? { alg: "ML-DSA-44", multikey } : null;
    }
    if (jwk.kty === "EC" && jwk.crv === "P-256") {
      const { kty, crv, x, y } = jwk;
      return { alg: "ES256", key: await crypto.subtle.importKey("jwk", { kty, crv, x, y }, ES256_PARAMS, true, ["verify"]) };
    }
  } catch {
    // fall through
  }
  return null;
}

export async function signJwt(payload: Record<string, unknown>, keypair: SigningKeypair): Promise<string> {
  const header = { alg: keypair.alg, typ: "JWT", kid: keypair.kid };
  const signingInput = `${b64urlJson(header)}.${b64urlJson(payload)}`;
  const sig = await keypair.sign(new TextEncoder().encode(signingInput));
  return `${signingInput}.${b64url(sig)}`;
}

/** Verifies a JWT whose header `alg` equals the key's algorithm, and that has not expired. Returns the payload, or null. */
export async function verifyJwt(token: string, key: JwtVerifyKey): Promise<Record<string, unknown> | null> {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  let header: Record<string, unknown>;
  try {
    header = JSON.parse(new TextDecoder().decode(b64urlDecode(headerB64)));
  } catch {
    return null;
  }
  if (header.alg !== key.alg) return null;
  const data = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
  let valid: boolean;
  if (key.alg === "ML-DSA-44") {
    valid = await verifyRawBytes(data, "u" + sigB64, key.multikey);
  } else {
    valid = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key.key, b64urlDecode(sigB64) as BufferSource, data);
  }
  if (!valid) return null;
  const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(payloadB64)));
  if (typeof payload.exp === "number" && Date.now() / 1000 > payload.exp) return null;
  return payload;
}

/** PKCE S256 challenge verification: base64url(sha256(code_verifier)) === code_challenge. */
export async function verifyPkce(codeVerifier: string, codeChallenge: string): Promise<boolean> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier));
  return b64url(digest) === codeChallenge;
}

/** Decodes a JWT's header and payload without verifying its signature -- only safe to use to decide *how* to verify (which issuer's own key to fetch), never as a substitute for verifyJwt's own signature check. */
export function decodeJwtUnsafe(token: string): { header: Record<string, unknown>; payload: Record<string, unknown> } | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    return {
      header: JSON.parse(new TextDecoder().decode(b64urlDecode(parts[0]))),
      payload: JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1]))),
    };
  } catch {
    return null;
  }
}

export { b64url, b64urlDecode };
