# M1 — Identity & Authentication

**Status:** M1.2–M1.4 implementation and security remediation are complete on the draft PR; hosted CI, automated SQLite-backed Worker tests, local Wrangler D1 migrations, typecheck, build, and Wrangler dry-run pass. Real Cloudflare D1 and browser/platform WebAuthn validation remain outstanding.  
**Decisions:** Passkeys (WebAuthn); new-device authorization by an already-authorized device; exactly two account slots; no public signup.

## Scope

M1 establishes account identity, passkey authentication, device registration and authorization, revocable sessions, and controlled first-device provisioning. It does not implement E2EE, message delivery, attachment handling, or calls. Device approval in M1 is an account-access decision; M2 must separately establish and verify each device's cryptographic identity before it is trusted for E2EE.

## Fixed account model

- The only account identifiers are `owner-a` and `owner-b`.
- The database enforces this allowlist with a CHECK constraint and a unique primary key.
- Both account rows are seeded by migration. There is no public account-creation endpoint.
- Initial first-device enrollment is a controlled operator action that issues a short-lived, single-use invitation for one specific account. Invitation secrets are shown only once, stored server-side only as a SHA-256 digest, and never logged. The atomic invitation claim is bound to the one pending device that consumes it.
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

Passkeys are account credentials and may be device-bound or synced. M1 accepts both because synced passkeys are necessary for broad platform compatibility. Approval authorizes the credential for the account; it does not prove that the credential is confined to one physical device. Registration sends the account's existing credentials in `excludeCredentials` to prevent accidental duplicate registration. Store credential IDs, public keys, supported transports, and authenticator backup metadata only as needed. No passkey private key or biometric data is sent to HAVEN.

M1 records WebAuthn backup eligibility and backup state for accepted credentials. Continue to follow the selected library's documented signature-counter behavior; do not add a naive strict-increment rule. M2 must establish separate cryptographic device identities and trust relationships before HAVEN can claim per-physical-device isolation.

## Device enrollment and approval

- The first device for each account is enrolled through a controlled, one-time invitation.
- A new device creates a pending authorization request. It cannot access account data or obtain a normal session while pending.
- An already-active device belonging to the same account must explicitly approve the request.
- The requesting device displays an eight-character comparison code. The approver must receive and enter the matching code through a separate trusted channel; the code is stored only as a digest.
- Approval requires a fresh passkey assertion from the approving device, not merely an existing seven-day session cookie.
- Cross-account approval is forbidden. Revoked devices cannot approve. Approval requests expire and are single-use; `consumed_at` is written atomically with credential enrollment.
- Pairing requests carry only a hash of a one-time pairing token in the database.
- A pending device becomes active only after the server has verified its passkey registration ceremony and recorded the approval.
- Revocation immediately invalidates sessions for that device and cancels unconsumed approvals issued by it. Logout-all invalidates all sessions and outstanding requests.
- Enrollment, revocation, and their associated session state changes are committed through D1 batches. The last-active-device guard is enforced in the revocation `UPDATE` itself.
- M1 approval authorizes account access only. M2 must add cryptographic device identity, authenticated key exchange, verification, and secure multi-device key distribution.

## Sessions

- Generate opaque, high-entropy session tokens on the server.
- Return tokens only over HTTPS and store only a SHA-256 digest in D1.
- Browser clients should use Secure, HttpOnly, SameSite cookies; never localStorage or sessionStorage for bearer tokens.
- Use short, configurable session lifetimes, server-side revocation, rotation after successful device approval/revocation, and CSRF protection for cookie-authenticated state changes.
- Require a fresh passkey assertion before approving a device, revoking a device, or revoking all sessions.
- Every protected request checks session expiry/revocation and active device status.
- Logout revokes the current session; logout-all revokes all sessions for the account.

## Data model

The D1 migrations define accounts, devices, passkey credentials, one-time challenges, one-time first-device invitations, pending device-authorization requests, and hashed sessions. Device authorization requests store digests of the one-time pairing token and comparison code, plus an atomic `consumed_at` marker. The account row records first-device enrollment completion. Timestamps are Unix milliseconds. The schema intentionally stores no plaintext messages or E2EE private keys.

## API work packages

1. **M1.1 — Data model and shared contracts:** fixed account slots, schema, state types, policy helpers and tests.
2. **M1.2 — Passkey ceremonies:** select and pin the maintained WebAuthn libraries; implement registration and authentication challenge/verification endpoints, D1 challenge persistence, and ceremony security tests.
3. **M1.3 — Provisioning and device approval:** controlled first-device invite issuance, pending device flow, approval and revocation.
4. **M1.4 — Sessions and client UX:** secure cookie/session lifecycle, sign-in UI, device list, approval UI and logout.
5. **M1.5 — Security validation:** automated route and SQLite-backed transaction regression tests cover pairing method, revoked approvers, failed enrollment rollback, fresh passkey step-up, and session rotation. Remaining checks include real Cloudflare D1 and real browser/platform WebAuthn validation plus production HTTPS origin/RP ID configuration. Automated route tests now cover origin mismatch, invalid RP configuration, cross-account approval, session expiry, request-size limits, rate limiting, and pairing rollback; real D1 concurrency behavior still requires validation.

## Security acceptance criteria

- No third account can be created through API or direct database writes.
- Public signup is absent.
- Passkey ceremonies reject invalid origin/RP ID, invalid signatures, wrong ceremony types, expired challenges and replay.
- A pending device cannot access protected routes.
- Only an active device of the same account can approve a pending device, with a matching out-of-band comparison code and fresh passkey assertion.
- Synced/multi-device passkeys are accepted; credentials belonging to currently active devices are excluded from new registration ceremonies. Credentials belonging only to revoked devices do not block re-enrollment.
- Revoked devices cannot authenticate, approve, or reuse sessions; approvals they issued are invalidated.
- Enrollment is atomic: a failed credential insert cannot leave an active device without a passkey or consume the first-device invitation.
- Sensitive approval/revocation actions rotate the current session; logout-all ends all sessions.
- Session token plaintext is never persisted or logged.
- No plaintext message content or E2EE private key is stored by the backend.
- Security-sensitive operations are tested against both account slots and cross-account attempts.

## Explicitly deferred

E2EE identity keys, device-to-device cryptographic verification, secure key transfer, recovery of E2EE keys, message encryption, and calls belong to M2 and later. M1 must not claim these properties.


### Local D1 CI smoke test

CI applies the migration set to an isolated local Wrangler D1 database and verifies that exactly two fixed account slots are seeded. This validates Wrangler's local D1 migration path, but it does not replace production D1 validation or full Worker-runtime tests.


## Passkey portability decision (M1)

M1 accepts both single-device and synced passkeys. Approval authorizes a passkey credential for the account; it does not prove that a credential is confined to one physical device. This is intentional for Web, Android, and desktop compatibility. M2 must introduce separate cryptographic device identity and device-to-device trust before claiming per-physical-device cryptographic isolation. The credential's WebAuthn backup-eligibility and backup-state metadata are retained for future policy and security review.


## Pairing-window policy (M1)

A new-device request requires a one-use pairing token created by an already-authorized device after fresh passkey verification. The token expires after 10 minutes, is stored only as a digest, and can create exactly one pending request. The approving device must still be active when the window is opened and when it is consumed. This prevents unauthenticated callers from filling an account's pending-request slots.

## Account recovery (M1)

The operator-only recovery procedure is documented in [M1 deployment](./M1-DEPLOYMENT.md#lost-device-account-recovery). It revokes all devices and sessions for the selected account before allowing first-device enrollment again.
