# Security Policy

`did:guardian` is a cryptographic identity protocol with a reference registrar implementation. Vulnerabilities here can affect real identities and real recovery guarantees, so please report them privately rather than opening a public issue.

## Cryptography

did:guardian v1.0.0 is post-quantum. Every key and proof in the method uses ML-DSA-44 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) with the `mldsa44-jcs-2024` cryptosuite, and every hash is SHA-256. The reference registrar signs every OIDC access token with ML-DSA-44. ID tokens use ML-DSA-44 or, if a client chooses it, ES256. Held private keys are encrypted at rest with AES-256-GCM, and passwords are hashed with PBKDF2-HMAC-SHA256. These are all FIPS-approved algorithms. No FIPS 140-3 validation is claimed. See [Post-quantum security](https://guardianspec.org/docs/post-quantum/).

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the [Security tab](https://github.com/did-method-guardian/did-method-guardian/security) on this repository and select **Report a vulnerability**. This opens a private advisory visible only to maintainers until a fix is ready.

If you can't use that for some reason, open a GitHub issue asking for a private contact and a maintainer will follow up — please don't post vulnerability details publicly even in that initial issue.

Please include:
- The affected component (`packages/lib`, `packages/server`, `packages/cli`, or a specific deployed registrar)
- Steps to reproduce, or a minimal proof of concept
- What you believe the impact is (e.g., unauthorized operation signing, guardian-threshold bypass, impersonation, key material exposure)

## Scope

In scope:
- The `did:guardian` method itself (`packages/lib`) — operation validation, guardian threshold logic, signature verification, DID/document resolution
- The reference registrar (`packages/server`) — authentication, session handling, OIDC/OAuth flows, pending-operations signature collection, cross-registrar relay
- The reference CLI (`packages/cli`) — local key storage/handling, offline verification
- The live reference deployment, `guardianspec.org`

Out of scope:
- Third-party dependencies (report upstream, though we'd appreciate a heads-up)
- Denial-of-service findings that rely purely on sending high volumes of traffic, as opposed to an amplification or resource-exhaustion bug in the application logic itself

## Response

This is a small, early-stage open-source project without a dedicated security team or a bug bounty program. We'll acknowledge reports as quickly as we can and aim to have a fix or mitigation plan before any public disclosure. If you don't hear back within a reasonable time, following up is welcome.
