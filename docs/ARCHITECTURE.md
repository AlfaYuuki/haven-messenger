# HAVEN Architecture

## Current implementation boundary

The repository is a React + TypeScript + Vite client, a Cloudflare Worker API, a D1 schema, and shared TypeScript contracts. The Worker serves the built client and routes authentication/device APIs. Wrangler configuration and local setup instructions are present; the D1 identifier is intentionally a local-only placeholder.

M1 implements passkey authentication, controlled first-device provisioning, additional-device approval, per-device sessions, revocation, and security hardening. This is account access control only. It does not establish E2EE device trust or implement message delivery.

## Intended system architecture

The client is the cryptographic trust boundary. Clients encrypt before sending and decrypt only after receiving. Workers route authenticated ciphertext; storage holds ciphertext and the minimum required metadata. Durable Objects coordinate live connections; D1 stores carefully minimized account/device/message-envelope metadata; R2 stores encrypted attachment blobs.

Multi-device E2EE is a protocol-level design problem, not merely copying a user's private key to each device. Each device needs an authenticated identity and a defined secure device-addition, verification, revocation, and recovery flow. M1 device authorization must not be treated as cryptographic trust.

Calls require a separate media threat model. WebRTC transport encryption alone does not automatically provide the desired end-to-end identity guarantees in every topology; evaluate peer-to-peer and SFU designs before selecting infrastructure.

## Current deployment boundary

- Local Worker and D1 development are documented in `docs/M1-DEPLOYMENT.md`.
- Production D1 provisioning, migration, secrets, custom HTTPS origin, and browser ceremony validation remain outstanding.
- GitHub Pages is suitable only for a static preview; the authenticated production app requires the Worker API and a matching WebAuthn origin/RP ID.
- No production account data or credentials belong in this repository.
