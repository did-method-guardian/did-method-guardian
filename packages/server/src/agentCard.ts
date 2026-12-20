// A2A (Agent2Agent) interop -- Agent Cards and the WebFinger discovery
// profile that resolves one to a *specific* identity under a multi-tenant
// domain. Investigated before any of this was written (B3's own first
// step, per the plan): A2A's own fixed well-known path
// (/.well-known/agent-card.json) is one-per-origin by construction, which
// doesn't fit this registrar's own multi-tenant /.well-known/guardian/
// <name> shape -- many identities under one domain. The answer, confirmed
// against the current A2A spec and a very recent (August 2026), still
// individual-draft WebFinger profile for exactly this problem
// (draft-zhao-a2a-webfinger-00): WebFinger is the *discovery* layer
// (resolves acct:<name>@<domain> to wherever that identity's own card
// actually lives), and the card itself is free to live at any URL the
// WebFinger response points to -- it doesn't have to be the fixed
// domain-root path. This registrar publishes one Agent Card per ward, at
// a path consistent with its own existing resolution scheme
// (/.well-known/guardian/<name>/agent-card.json), and still serves the
// fixed /.well-known/agent-card.json path too, for the one identity A2A's
// own single-agent-origin convention already expects there: this
// domain's own bare-domain root (spec §2.1) -- the same "_" convention
// did:guardian already uses everywhere else.
//
// Deliberately unsigned in this first pass -- A2A's own AgentCardSignature
// (JWS, canonicalized) is optional, not required, and real HTTPS already
// gives a verifier a weaker but real binding to this domain. Signing with
// the ward's own operational key (already custodied here, already
// published in its own DID Document) is a natural fit for later, not
// something this pass needs to block on.

import type { Env } from "./env.js";
import { didForSegment } from "./registrar.js";
import { getLog, getNameEntry } from "./db.js";

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });
}

// The did:guardian method version this registrar implements (matches the
// spec URL's own v1.0.0) -- A2A's AgentCard.version is documented as "the
// version of the agent," and the real agent operating under this DID is an
// external system this registrar knows nothing about, so the most honest
// substitute is the one version we actually know: the protocol this card's
// own identity facts conform to.
const DID_GUARDIAN_SPEC_VERSION = "1.0.0";

/**
 * A minimal, honest AgentCard, updated to the current A2A AgentCard proto
 * shape (a2aproject/A2A v1.0.1) -- `securitySchemes` values are a
 * discriminated union keyed by scheme type, not a flat `{type, ...}` object,
 * and `security` is now `securityRequirements`, an array of
 * `{schemes: {<name>: {list: [...scopes]}}}`.
 *
 * `capabilities`/`skills`/`defaultInputModes`/`defaultOutputModes` are
 * REQUIRED by the proto, but this registrar has no real data for any of
 * them -- they're application-level facts about what a ward's own operator
 * actually does with their agent, never something the method or this
 * registrar knows. Filled with the most conservative, honest values rather
 * than fabricated ones: no special capabilities claimed, no skills known,
 * and the one input/output mode every agent can be assumed to handle.
 *
 * `supportedInterfaces` is also REQUIRED -- deliberately omitted. It names
 * the URL where an A2A JSON-RPC/gRPC/HTTP+JSON transport actually answers
 * message/send-style calls, and this registrar doesn't operate one: it's an
 * identity and discovery provider for whatever external agent uses this
 * DID, not the agent runtime itself. Inventing a URL here would claim a
 * capability nothing actually serves. (The spec's own canonical minimal
 * AgentCard example omits this and several other REQUIRED fields too, so a
 * strict validator rejecting an identity-only card isn't settled behavior
 * either way.)
 */
function buildAgentCard(did: string, name: string, env: Env): unknown {
  const base = `https://${env.REGISTRAR_DOMAIN}`;
  return {
    id: did,
    name,
    description: `A did:guardian identity at ${env.REGISTRAR_DOMAIN} -- recoverable, revocable, and transferable via configurable group guardianship, never by impersonation.`,
    version: DID_GUARDIAN_SPEC_VERSION,
    capabilities: { streaming: false, pushNotifications: false },
    defaultInputModes: ["text/plain"],
    defaultOutputModes: ["text/plain"],
    skills: [],
    securitySchemes: {
      oidc: { openIdConnectSecurityScheme: { openIdConnectUrl: `${base}/.well-known/openid-configuration` } },
    },
    securityRequirements: [{ schemes: { oidc: { list: [] } } }],
  };
}

/** GET /.well-known/guardian/<name>/agent-card.json, and GET /.well-known/agent-card.json for the bare-domain root (A2A's own fixed-path convention, which this registrar satisfies for that one identity specifically). */
export async function handleAgentCard(env: Env, name: string | null): Promise<Response> {
  const did = didForSegment(env, name ?? "_");
  const log = await getLog(env, did);
  if (log.length === 0) return json({ error: "not found" }, 404);
  const displayName = name ?? env.REGISTRAR_DOMAIN;
  return json(buildAgentCard(did, displayName, env));
}

const OIDC_ISSUER_REL = "http://openid.net/specs/connect/1.0/issuer";
const A2A_SELF_REL = "self";

/**
 * GET /.well-known/webfinger?resource=acct:<name>@<domain>[&rel=...] (RFC
 * 7033 shape) -- serves two independent discovery profiles over the same
 * endpoint, since both resolve the same "is this identifier real on this
 * registrar" question and RFC 7033 itself is rel-filtered, not single-
 * purpose:
 *
 * - draft-zhao-a2a-webfinger-00's own profile (rel: "self", the draft's
 *   choice -- no new link relation defined): resolves to the ward's own
 *   Agent Card, the multi-tenant discovery step the fixed well-known path
 *   alone can't provide.
 * - OpenID Connect Discovery 1.0's own WebFinger usage (rel:
 *   "http://openid.net/specs/connect/1.0/issuer"): what a relying party
 *   that only has a user's identifier (e.g. Tailscale's own "log in with
 *   your identity provider" flow, given "alice@guardianspec.org") actually
 *   calls first, before ever fetching /.well-known/openid-configuration.
 *   Every identity on this registrar shares the same issuer (there's one
 *   OIDC provider per registrar, not per ward) -- this step is purely
 *   "does this identifier exist here at all," not a per-ward value.
 *
 * `rel` filters per RFC 7033: zero or more `rel` params given means return
 * only matching links; none given means return every link this registrar
 * knows for the resource.
 */
export async function handleWebfinger(env: Env, url: URL): Promise<Response> {
  const resource = url.searchParams.get("resource");
  if (!resource) return json({ error: "resource parameter is required" }, 400);
  const m = resource.match(/^acct:([^@]+)@(.+)$/);
  if (!m) return json({ error: 'resource must be an "acct:" URI, e.g. acct:alice@acme.com' }, 400);
  const [, rawName, domain] = m;
  if (domain !== env.REGISTRAR_DOMAIN) return json({ error: `this registrar only resolves resources at ${env.REGISTRAR_DOMAIN}` }, 404);

  // "_" is the bare-domain root identity's own reserved local part
  // everywhere else (login, email) -- WebFinger resolution never applied
  // that same translation, so acct:_@domain silently 404'd instead of
  // resolving root. The stored name for root is "", never the literal "_".
  const name = rawName === "_" ? "" : rawName;
  const ward = await getNameEntry(env, env.REGISTRAR_DOMAIN, name);
  if (!ward) return json({ error: "not found" }, 404);

  const requestedRels = url.searchParams.getAll("rel");
  const wantsRel = (rel: string) => requestedRels.length === 0 || requestedRels.includes(rel);

  const links: Array<{ rel: string; type?: string; href: string }> = [];
  if (wantsRel(A2A_SELF_REL)) {
    links.push({
      rel: A2A_SELF_REL,
      type: "application/a2a+json",
      href: `https://${env.REGISTRAR_DOMAIN}/.well-known/guardian/${name || "_"}/agent-card.json`,
    });
  }
  if (wantsRel(OIDC_ISSUER_REL)) {
    links.push({ rel: OIDC_ISSUER_REL, href: `https://${env.REGISTRAR_DOMAIN}` });
  }

  return json({ subject: resource, links });
}
