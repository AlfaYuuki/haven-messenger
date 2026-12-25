# M1 — Identity & Authentication

**Status:** M1.2–M1.4 implementation committed; live integration and security validation remain.  
**Decisions:** Passkeys (WebAuthn); new-device authorization by an already-authorized device; exactly two account slots; no public signup.

## Scope

M1 establishes account identity, passkey authentication, device registration and authorization, revocable sessions, and controlled first-device provisioning. It does not implement E2EE, message delivery, attachment handling, or calls. Device approval in M1 is an account-access decision; M2 must separately establish and verify each device's cryptographic identity before it is trusted for E2EE.

## Fixed account model

- The only account identifiers are `owner-a` and `owner-b`.
- The database enforces this allowlist with a CHECK constraint and a unique primary key.
- Both account rows are seeded by migration. There is no public account-creation endpoint.
- Initial first-device enrollment is a controlled operator action that issues a short-lived, single-use invitation for one specific account. Invitation secrets are shown only once, stored server-side only as a SHA-256 digest, and never logged.
- Invitation issuance must be an authenticated operator workflow or a controlled local provisioning command. Do not add a public admin endpoint or commit invitation values.

## Authentication

Use WebAuthn/passkeys through a maintained, reviewed server library. Do not implement WebAuthn signature verification or cryptographic primitives by hand.

### Selected libraries

- Worker: `@simplewebauthn/server@14.2.1`
- Browser: `@simplewebauthn/browser@14.2.0`

The selected server library documents Cloudflare Workers runtime support. Versions are pinned exactly rather than using floating ranges. The library dependency selection does not mean the ceremonies or production deployment are complete.

Registration and authentication ceremonies must:
1. Generate challenges using a cryptographically secure random source.
2. Store only a digest of each challenge with its purpose, account/device context, and short expiry.
3. Consume each challenge exactly once, atomically.
4. Validate challenge, origin, RP ID, ceremony type, user-presence/user-verification policy, credential ownership, and signature using the selected library.
5. Reject expired, consumed, malformed, cross-account, or replayed ceremonies.
6. Avoid logging challenge values, credential assertions, invitation values, or session tokens.

The Worker currently has a Web Crypto helper for SHA-256 challenge digests, high-entropy opaque tokens, and atomic one-time challenge consumption. These primitives are not a substitute for the WebAuthn library's ceremony verification.

Passkey credentials are per device. Store credential IDs, public keys, supported transports, and authenticator metadata only as needed. No passkey private key or biometric data is sent to HAVEN.

For synced passkeys, authenticator signature counters may be zero or non-monotonic. Apply the selected library's documented counter and backup-state guidance; do not blindly reject every non-increasing counter.

## Device enrollment and approval

- The first device for each account is enrolled through a controlled, one-time invitation.
- A new device creates a pending authorization request. It cannot access account data or obtain a normal session while pending.
- An already-active device belonging to the same account must explicitly approve the request.
- Cross-account approval is forbidden. Revoked devices cannot approve. Approval requests expire and are single-use.
- Pairing requests carry only a hash of a one-time pairing token in the database.
- A pending device becomes active only after the server has verified its passkey registration ceremony and recorded the approval.
- Revocation immediately invalidates sessions for that device.
- M1 approval authorizes account access only. M2 must add cryptographic device identity, authenticated key exchange, verification, and secure multi-device key distribution.

## Sessions

- Generate opaque, high-entropy session tokens on the server.
- Return tokens only over HTTPS and store only a SHA-256 digest in D1.
- Browser clients should use Secure, HttpOnly, SameSite cookies; never localStorage or sessionStorage for bearer tokens.
- Use short, configurable session lifetimes, server-side revocation, rotation after sensitive transitions, and CSRF protection for cookie-authenticated state changes.
- Every protected request checks session expiry/revocation and active device status.
- Logout revokes the current session; logout-all revokes all sessions for the account.

## Data model

The initial D1 migration defines accounts, devices, passkey credentials, one-time challenges, one-time first-device invitations, pending device-authorization requests, and hashed sessions. Device authorization requests store a digest of their one-time pairing token. Timestamps are Unix milliseconds. The schema intentionally stores no plaintext messages or E2EE private keys.

## API work packages

1. **M1.1 — Data model and shared contracts:** fixed account slots, schema, state types, policy helpers and tests.
2. **M1.2 — Passkey ceremonies:** select and pin the maintained WebAuthn libraries; implement registration and authentication challenge/verification endpoints, D1 challenge persistence, and ceremony security tests.
3. **M1.3 — Provisioning and device approval:** controlled first-device invite issuance, pending device flow, approval and revocation.
4. **M1.4 — Sessions and client UX:** secure cookie/session lifecycle, sign-in UI, device list, approval UI and logout.
5. **M1.5 — Security validation:** replay, expiry, origin/RP ID, cross-account, revoked-device, rate-limit and session tests; document deployment secrets/bindings without committing values.

## Security acceptance criteria

- No third account can be created through API or direct database writes.
- Public signup is absent.
- Passkey ceremonies reject invalid origin/RP ID, invalid signatures, wrong ceremony types, expired challenges and replay.
- A pending device cannot access protected routes.
- Only an active device of the same account can approve a pending device.
- Revoked devices cannot authenticate, approve, or reuse sessions.
- Session token plaintext is never persisted or logged.
- No plaintext message content or E2EE private key is stored by the backend.
- Security-sensitive operations are tested against both account slots and cross-account attempts.

## Explicitly deferred

E2EE identity keys, device-to-device cryptographic verification, secure key transfer, recovery of E2EE keys, message encryption, and calls belong to M2 and later. M1 must not claim these properties.
