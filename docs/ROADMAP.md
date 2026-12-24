# HAVEN Roadmap

## M0 — Foundation
- [x] Initial monorepo scaffold
- [x] React + TypeScript + Vite client shell
- [x] Dark premium visual foundation
- [x] Shared package and two-account product constants
- [x] Worker health-check source skeleton
- [ ] Validate clean install, tests, typecheck and production build
- [ ] Initialize Tauri desktop and Android shells with current toolchain
- [ ] Validate Cloudflare `cf` CLI and add account-specific deployment config
- [ ] Add CI workflow and review branch protections
- [ ] Add D1 migration baseline only after data model review

## M1 — Identity and authentication
Provision two identities through controlled setup; authentication, sessions, device registry and device authorization. No public signup.

## M2 — Cryptographic foundation
Select and validate an established E2EE implementation; device identity, session establishment, verification, key storage, multi-device protocol and recovery design.

## M3 — Real-time messaging
WebSocket delivery, ciphertext persistence, offline queue, acknowledgements, ordering and retry semantics.

## M4 — Multimedia
Encrypt attachments client-side, upload ciphertext to R2, integrity checks and voice messages.

## M5 — Advanced messaging
Replies, reactions, edits, deletion, read receipts and disappearing messages.

## M6 — Calls
WebRTC signaling, ICE/STUN/TURN strategy, encrypted media transport and call UX.

## M7 — Cross-platform integration
Web, Android and desktop packaging, secure storage, notifications and multi-device synchronization.

## M8 — Security and reliability
Threat-model review, independent audit, recovery tests, abuse/rate limiting, observability minimization and incident procedures.

## M9 — Production
Production deployment, operational runbooks, release signing, monitoring and final acceptance.
