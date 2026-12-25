# HAVEN Threat Model

This is an active threat-model checklist, not a completed security assessment. M1 account authentication and device authorization are implemented but remain under validation. E2EE and messaging are not implemented.

## Assets

Message plaintext, identity keys, device keys, account recovery material, attachment plaintext, session tokens, invitation tokens, pairing tokens, WebAuthn challenges, and relationship metadata.

## Trust boundaries

User devices; browser/native runtime; public internet; Cloudflare Worker/API; Durable Objects; D1; R2; push notification providers; call signaling and media relays.

## M1 threats and current mitigations

| Threat | Current mitigation | Remaining concern |
|---|---|---|
| Unauthorized first-device enrollment | Controlled one-time invitation; hashed token; atomic first-device completion guard | Operator workflow and production D1 access need review |
| Unauthorized additional-device enrollment | Pending state; same-account active approver; out-of-band code; fresh passkey assertion | Real-browser two-device testing remains |
| Revoked approver completing stale approval | Active-approver and expiry checks inside the enrollment transaction; revoke/logout-all invalidate outstanding approvals | Concurrency behavior still needs real D1 testing |
| Replay of WebAuthn challenge | Hashed, context-bound, short-lived, atomic single-use challenge | Real authenticator/browser tests remain |
| Session theft | Opaque high-entropy token, digest-only storage, Secure/HttpOnly/SameSite cookie, revocation | HTTPS deployment and recovery process remain |
| Cross-account access | Fixed account slots and same-account SQL predicates | Full route-level negative test coverage remains |
| Request spam | IP-hash rate limits, pending-request cap, short expiry | IP rotation can bypass IP-only limits |
| Malicious framing/script injection | CSP, frame protection, content-type and referrer headers | Validate the built output and production headers |

## E2EE and later-milestone threats

Unauthorized account/device enrollment, device theft, phishing, session theft, server/database compromise, malicious dependency or update, replay/tampering, metadata exposure, insecure backups, notification leakage, attachment substitution, call signaling impersonation, and recovery abuse.

## Required mitigations to design

Authenticated device enrollment; protocol-based E2EE; hardware/platform secure key storage where available; short-lived sessions; device revocation; signed/verified releases; dependency review; ciphertext-only server storage; attachment integrity; minimal notification content; retention limits; and tested recovery.

M1 approval is not cryptographic device identity. M2 must establish and verify device keys and authenticated key exchange before the server or another client treats a device as E2EE-trusted.
