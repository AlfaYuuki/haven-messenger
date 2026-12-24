# Initial Threat Model (M0 planning)

## Assets
Message plaintext, identity keys, device keys, account recovery material, attachment plaintext, session tokens and relationship metadata.

## Trust boundaries
User devices; browser/native runtime; public internet; Cloudflare Worker/API; Durable Objects; D1; R2; push notification providers; call signaling and media relays.

## Threats to evaluate
Unauthorized account/device enrollment, device theft, phishing, session theft, server/database compromise, malicious dependency or update, replay/tampering, metadata exposure, insecure backups, notification leakage, attachment substitution, call signaling impersonation and recovery abuse.

## Required mitigations to design
Authenticated device enrollment, protocol-based E2EE, hardware/platform secure key storage where available, short-lived sessions, device revocation, signed/verified releases, dependency review, ciphertext-only server storage, attachment integrity, minimal notification content, retention limits and tested recovery.

This is an initial checklist, not a completed security assessment.
