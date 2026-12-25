# HAVEN Roadmap

## M0 — Foundation

- [x] Initial monorepo scaffold
- [x] React + TypeScript + Vite client shell
- [x] Dark premium visual foundation
- [x] Shared package and two-account product constants
- [x] Worker health-check source skeleton
- [x] CI workflow and baseline typecheck/test/build validation
- [ ] Initialize and validate Tauri desktop and Android shells

## M1 — Identity and authentication

- [x] Fixed two-account identity model; no public signup
- [x] Controlled first-device invitation flow
- [x] Passkey registration and discoverable authentication endpoints
- [x] Hashed challenges, opaque sessions, secure cookies, and device registry
- [x] Additional-device approval and revocation UI
- [x] Atomic enrollment/revocation hardening and approval invalidation
- [x] Synced and device-bound passkey support, comparison code, and fresh passkey step-up
- [x] Automated route and SQLite-backed transaction regression tests, including origin, cross-account, session-expiry, request-size, and pairing rollback cases
- [x] Sequential D1 migration ordering and local Wrangler D1 migration smoke-test coverage
- [x] Complete hosted CI validation on the final remediation head (Linux validation and Windows operator smoke jobs pass)
- [x] Run native Windows provisioning/recovery script smoke tests with a mocked Wrangler CLI (no remote account access)
- [ ] Run full local Worker/D1 integration and real browser/platform WebAuthn tests
- [ ] Validate against a configured HTTPS origin and real D1 before production

## M2 — Cryptographic foundation

Select and validate an established E2EE implementation; device identity, authenticated session establishment, verification, key storage, multi-device protocol, and recovery design.

## M3 — Real-time messaging

WebSocket delivery, ciphertext persistence, offline queue, acknowledgements, ordering, and retry semantics.

## M4 — Multimedia

Encrypt attachments client-side, upload ciphertext to R2, integrity checks, and voice messages.

## M5 — Advanced messaging

Replies, reactions, edits, deletion, read receipts, and disappearing messages.

## M6 — Calls

WebRTC signaling, ICE/STUN/TURN strategy, encrypted media transport, and call UX.

## M7 — Cross-platform integration

Web, Android, and desktop packaging, secure storage, notifications, and multi-device synchronization.

## M8 — Security and reliability

Threat-model review, independent audit, recovery tests, abuse/rate limiting, observability minimization, and incident procedures.

## M9 — Production

Production deployment, operational runbooks, release signing, monitoring, and final acceptance.
