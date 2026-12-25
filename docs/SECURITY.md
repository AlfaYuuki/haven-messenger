# HAVEN Security Status

HAVEN is in active development and is **not production-ready**. M1 implements account authentication and device authorization. E2EE, message transport, encrypted attachments, and calls are not implemented.

## Repository and data handling

Because the source repository is public:
- Never commit API tokens, passwords, private keys, signing keys, real user data, or production environment files.
- Use placeholders in examples and `.env.example` only.
- Do not place private identity material in GitHub Actions logs or artifacts.
- Review dependencies and lockfile changes.
- Treat issue reports and logs as potentially public.

Public source code does not expose private D1 records or private conversations by itself. Production data, secrets, and credentials must remain outside Git.

## M1 controls

- Exactly two fixed account slots; no public signup.
- First-device enrollment uses a controlled, one-time invitation.
- WebAuthn/passkeys are verified with the maintained SimpleWebAuthn server library.
- Challenges, pairing tokens, invitation tokens, and session tokens are not stored in plaintext.
- Challenges are context-bound, short-lived, and atomically consumed.
- Only active same-account devices can approve another device.
- Approval requires an out-of-band comparison code and a fresh passkey assertion.
- Synced/multi-device passkeys are accepted for platform compatibility. M1 authorizes a passkey credential, not a unique physical device; M2 adds separate cryptographic device identity and trust.
- Enrollment and revocation state changes use D1 batches.
- Revocation invalidates sessions and outstanding approvals; logout-all invalidates all account sessions and pending approvals.
- Browser sessions use Secure, HttpOnly, SameSite cookies; state-changing requests validate the exact Origin.
- Worker API responses and static assets receive security headers.

## Security requirements still outstanding

- Real Cloudflare D1 and HTTPS/browser WebAuthn integration tests.
- Current-head CI confirmation after the latest client-side secret-state cleanup.
- Independent security review and recovery testing.
- M2 E2EE device identity, authenticated key exchange, verification, encrypted message storage, and secure key recovery.
- Production secrets, backup, retention, monitoring, and incident-response configuration.

Use established audited protocols; do not write custom cryptography. Keep plaintext and decryption keys on authorized clients. Encrypt attachments before upload. Minimize metadata and retention. Do not claim E2EE or production security until independently validated.
